/-
  PycaCryptoCodeCert.Proofs.Compositional — Pillar P5 Compositional & Anti-Goodhart Proofs
  Proves PC09 (compositional 4-pillar end-to-end safety), PC10 (Anti-Goodhart Dual-TCB
  monotonicity: vendor-excluded <= 5% strictly dominates vendor-included <= 5%), and
  `ConstellationCore.CertComb.checkAllZip` 8-case boundary contract.
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, axioms <= {propext}).
-/
import PycaCryptoCodeCert.Spec.SecuritySpec
import PycaCryptoCodeCert.Proofs.X509NameConstraints
import PycaCryptoCodeCert.Proofs.X509PathBudget
import PycaCryptoCodeCert.Proofs.Pkcs7UniformError
import PycaCryptoCodeCert.Proofs.EccSubgroupAndBuffer

namespace PycaCryptoCodeCert.Proofs.Compositional

open ConstellationCore.CertComb
open ConstellationCore.ByteSec
open ConstellationCore.Protocol
open PycaCryptoCodeCert.Spec
open PycaCryptoCodeCert.Spec.X509NameConstraints
open PycaCryptoCodeCert.Spec.X509PathBudget
open PycaCryptoCodeCert.Spec.Pkcs7UniformError
open PycaCryptoCodeCert.Spec.EccSubgroupAndBuffer
open PycaCryptoCodeCert.Proofs.X509NameConstraints
open PycaCryptoCodeCert.Proofs.X509PathBudget
open PycaCryptoCodeCert.Proofs.Pkcs7UniformError
open PycaCryptoCodeCert.Proofs.EccSubgroupAndBuffer

/-- Aggregate Tier-1 soundness theorem across all 8 `pyca/cryptography` invariants (`H01..H06`, `M01..M02`). -/
theorem allEightPycaCryptoInvariants_sound :
    AllEightPycaCryptoInvariantsHold
      wildcardPermittedCheck
      wildcardExcludedPeerCheck
      pathBudgetCheck
      pkcs7DecryptUniformCode
      eccSubgroupCheck
      ffiContiguousBufferCheck
      ncLatticeCheck
      ffiNoOverlapCheck :=
  ⟨wildcardPermitted_safe,
   wildcardExcludedPeer_safe,
   pathBudget_safe,
   pkcs7UniformError_safe,
   eccSubgroup_safe,
   ffiContiguousBuffer_safe,
   ncLattice_safe,
   ffiNoOverlap_safe⟩

/-- `PC09`: Compositional 4-pillar end-to-end PKI + Path-Budget + PKCS#7 + ECC/FFI safety theorem. -/
theorem compositional_4pillar_end_to_end_safe
    (c base : RevDnsLabels) (hostLbl : Nat)
    (hperm : dnsConstraintPermitsRev c (DnsSanPattern.wildcard base) = true)
    (sigLimit maxDepth : Nat) (st : PathBuildState)
    (hreach : Reachable (x509PathBuildSys sigLimit maxDepth) st)
    (rsa1 len1 sym1 rsa2 len2 sym2 : Bool)
    (hfail1 : rsa1 = false ∨ len1 = false ∨ sym1 = false)
    (hfail2 : rsa2 = false ∨ len2 = false ∨ sym2 = false)
    (h n kH kN d : Nat)
    (hdiv : ValidCurveOrderDivisor h n kH kN d)
    (hecc : eccOrderPassesSubgroupCheck n d = true)
    (reqMut isReadonly strideNeg : Bool)
    (stride itemsize baseOff elemLen bufCap idx : Nat)
    (hbuf : ffiContiguousBufferCheck reqMut isReadonly strideNeg stride itemsize baseOff elemLen bufCap = true)
    (hidx : idx < elemLen) :
    dnsRevLabelsContains c (base ++ [hostLbl]) = true ∧
    (st.sigUsed ≤ sigLimit ∧ st.curDepth ≤ maxDepth ∧ st.budgetViolated = false) ∧
    pkcs7DecryptUniformCode rsa1 len1 sym1 false = pkcs7DecryptUniformCode rsa2 len2 sym2 false ∧
    d = n ∧
    ffiElemEnd baseOff idx stride itemsize ≤ bufCap := by
  have hp1 := dnsConstraintPermits_wildcard_covers_all_hosts c base hostLbl hperm
  have hp2 := x509PathBuildSys_safe_all_reachable sigLimit maxDepth st hreach
  have hp3 := pkcs7_zero_bleichenbacher_oracle rsa1 len1 sym1 rsa2 len2 sym2 hfail1 hfail2
  have hp4a := eccOrder_prime_of_subgroup_check h n kH kN d hdiv hecc
  have hp4b := (ffiContiguous_elem_in_bounds reqMut isReadonly strideNeg stride itemsize baseOff elemLen bufCap idx hbuf hidx).2
  exact ⟨hp1, ⟨hp2.1, hp2.2.1, hp2.2.2.2⟩, hp3, hp4a, hp4b⟩

/-- `PC10`: Anti-Goodhart Dual-TCB Monotonicity — if project-owned Tier-1 satisfies the
    `<= 5%` boundary (`20 * tier1 ≤ tier1 + ownedRest`), then adding any non-negative vendored
    proof canon (`vendor ≥ 0`) strictly preserves the 5-strata bound (`20 * tier1 ≤ tier1 + ownedRest + vendor`)
    and never inflates the ratio (`tier1 * (ownedTotal) ≤ tier1 * (ownedTotal + vendor)`). -/
theorem antiGoodhart_dual_tcb_monotonicity (tier1 ownedRest vendor : Nat)
    (h5pct : 20 * tier1 ≤ tier1 + ownedRest) :
    20 * tier1 ≤ tier1 + ownedRest + vendor ∧
    tier1 * (tier1 + ownedRest) ≤ tier1 * (tier1 + ownedRest + vendor) := by
  have hle : tier1 + ownedRest ≤ tier1 + ownedRest + vendor := Nat.le_add_right _ vendor
  exact ⟨Nat.le_trans h5pct hle, Nat.mul_le_mul_left tier1 hle⟩

/-- `ConstellationCore.CertComb.checkAllZip` 8-case boundary contract:
    if a list of 8 observed boolean outcomes matches the expected 8-case boundary vector
    under `checkAllZip`, then both lengths match and every paired verdict agrees identically. -/
theorem eightCaseBoundaryZip_exact (expected observed : List Bool)
    (hzip : checkAllZip (fun e o => decide (e = o)) expected observed = true) :
    expected.length = observed.length ∧
    ∀ i (h1 : i < expected.length) (h2 : i < observed.length),
      expected[i]'h1 = observed[i]'h2 := by
  refine ⟨checkAllZip_length (fun e o => decide (e = o)) expected observed hzip, ?_⟩
  intro i h1 h2
  have hpair := (checkAllZip_sound (fun e o => decide (e = o)) expected observed hzip).2 i h1 h2
  exact of_decide_eq_true hpair

end PycaCryptoCodeCert.Proofs.Compositional
