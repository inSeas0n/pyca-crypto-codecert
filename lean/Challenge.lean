/-
  Challenge — Palomar Mirror of Pillars P1–P5 Headline Theorems, ConstellationCore v1.5.0
  Composition & All 8 Historical/Mutant Disproofs (`H01–H06`, `M01–M02`).
  Contains 32 anonymous `example` mirrors and 39 `#guard_msgs (whitespace := lax) in #print axioms`
  axiom-ceiling pins confirming every theorem stays strictly <= {propext}
  (34 zero-axiom `[]`, 5 `[propext]`, 0 Classical.choice, 0 Quot.sound, 0 sorryAx, 0 native_decide).
-/
import PycaCryptoCodeCert

open ConstellationCore.CertComb
open ConstellationCore.Protocol
open ConstellationCore.ByteSec
open ConstellationCore.MemLayout
open PycaCryptoCodeCert.Spec
open PycaCryptoCodeCert.Spec.X509NameConstraints
open PycaCryptoCodeCert.Spec.X509PathBudget
open PycaCryptoCodeCert.Spec.Pkcs7UniformError
open PycaCryptoCodeCert.Spec.EccSubgroupAndBuffer
open PycaCryptoCodeCert.Proofs.X509NameConstraints
open PycaCryptoCodeCert.Proofs.X509PathBudget
open PycaCryptoCodeCert.Proofs.Pkcs7UniformError
open PycaCryptoCodeCert.Proofs.EccSubgroupAndBuffer
open PycaCryptoCodeCert.Proofs.Compositional
open PycaCryptoCodeCert.BugInjection

/-! ### Part 1: 8 Patched `pyca/cryptography@51.0.1` Tier-1 Soundness Mirrors -/

example : WildcardPermittedSafe wildcardPermittedCheck := wildcardPermitted_safe
example : WildcardExcludedPeerSafe wildcardExcludedPeerCheck := wildcardExcludedPeer_safe
example : PathBudgetSafe pathBudgetCheck := pathBudget_safe
example : Pkcs7UniformErrorSafe pkcs7DecryptUniformCode := pkcs7UniformError_safe
example : EccSubgroupSafe eccSubgroupCheck := eccSubgroup_safe
example : FfiContiguousBufferSafe ffiContiguousBufferCheck := ffiContiguousBuffer_safe
example : NameConstraintLatticeSafe ncLatticeCheck := ncLattice_safe
example : FfiNoOverlapSafe ffiNoOverlapCheck := ffiNoOverlap_safe

/-! ### Part 2: Pillars P1–P5 & ConstellationCore v1.5.0 Structural Mirrors (`PC01–PC10`) -/

example (c base : RevDnsLabels) (hostLbl : Nat)
    (hperm : dnsConstraintPermitsRev c (DnsSanPattern.wildcard base) = true) :
    dnsRevLabelsContains c (base ++ [hostLbl]) = true :=
  dnsConstraintPermits_wildcard_covers_all_hosts c base hostLbl hperm

example (base : RevDnsLabels) (peerLbl : Nat) :
    dnsConstraintExcludesRev (base ++ [peerLbl]) (DnsSanPattern.wildcard base) = true :=
  dnsConstraintExcludes_direct_child_wildcard base peerLbl

example (hasPermitted inPermitted : Bool) :
    ncLatticeCheck hasPermitted inPermitted true = false :=
  ncLattice_excluded_overrides_permitted hasPermitted inPermitted

example (hasPermitted : Bool) (sanFlags : List (Bool × Bool))
    (h : ncCheckAllSans hasPermitted sanFlags = true) :
    ∀ p, p ∈ sanFlags → ncLatticeCheck hasPermitted p.1 p.2 = true ∧ p.2 = false :=
  ncCheckAllSans_sound hasPermitted sanFlags h

example (visits distinctCerts pathLen maxDepth : Nat)
    (h : dedupVisitBoundCheck visits distinctCerts pathLen maxDepth = true) :
    1 ≤ distinctCerts ∧ visits ≤ distinctCerts ∧ pathLen ≤ Nat.min maxDepth distinctCerts :=
  dedupVisitBound_sound visits distinctCerts pathLen maxDepth h

example :
    ∀ s, Reachable (x509PathBuildSys DEFAULT_SIG_CHECK_LIMIT DEFAULT_MAX_CHAIN_DEPTH) s →
      s.sigUsed ≤ 128 ∧ s.curDepth ≤ 8 ∧ s.budgetViolated = false :=
  defaultBudget_never_exceeded

example (rsa1 len1 sym1 rsa2 len2 sym2 : Bool)
    (h1 : rsa1 = false ∨ len1 = false ∨ sym1 = false)
    (h2 : rsa2 = false ∨ len2 = false ∨ sym2 = false) :
    pkcs7DecryptUniformCode rsa1 len1 sym1 false = pkcs7DecryptUniformCode rsa2 len2 sym2 false :=
  pkcs7_zero_bleichenbacher_oracle rsa1 len1 sym1 rsa2 len2 sym2 h1 h2

example (h n kH kN d : Nat)
    (hdiv : ValidCurveOrderDivisor h n kH kN d)
    (hchk : eccOrderPassesSubgroupCheck n d = true) : d = n :=
  eccOrder_prime_of_subgroup_check h n kH kN d hdiv hchk

example (reqMut isReadonly strideNeg : Bool)
    (stride itemsize baseOff elemLen bufCap idx : Nat)
    (hok : ffiContiguousBufferCheck reqMut isReadonly strideNeg stride itemsize baseOff elemLen bufCap = true)
    (hidx : idx < elemLen) :
    noOverflowWindow baseOff (elemLen * itemsize) bufCap ∧
    ffiElemEnd baseOff idx stride itemsize ≤ bufCap :=
  ffiContiguous_elem_in_bounds reqMut isReadonly strideNeg stride itemsize baseOff elemLen bufCap idx hok hidx

example (dStart dLen bStart bLen : Nat)
    (hdpos : 0 < dLen) (hbpos : 0 < bLen)
    (hok : ffiNoOverlapCheck dStart dLen bStart bLen = true) :
    spansDisjoint dStart dLen bStart ∨ spansDisjoint bStart bLen dStart :=
  ffiNoOverlap_implies_spansDisjoint dStart dLen bStart bLen hdpos hbpos hok

example (tier1 ownedRest vendor : Nat) (h5pct : 20 * tier1 ≤ tier1 + ownedRest) :
    20 * tier1 ≤ tier1 + ownedRest + vendor ∧
    tier1 * (tier1 + ownedRest) ≤ tier1 * (tier1 + ownedRest + vendor) :=
  antiGoodhart_dual_tcb_monotonicity tier1 ownedRest vendor h5pct

example (expected observed : List Bool)
    (hzip : checkAllZip (fun e o => decide (e = o)) expected observed = true) :
    expected.length = observed.length ∧
    ∀ i (h1 : i < expected.length) (h2 : i < observed.length),
      expected[i]'h1 = observed[i]'h2 :=
  eightCaseBoundaryZip_exact expected observed hzip

example :
    AllEightPycaCryptoInvariantsHold
      wildcardPermittedCheck wildcardExcludedPeerCheck pathBudgetCheck pkcs7DecryptUniformCode
      eccSubgroupCheck ffiContiguousBufferCheck ncLatticeCheck ffiNoOverlapCheck :=
  allEightPycaCryptoInvariants_sound

example :
    ¬ WildcardPermittedSafe Historical.H01.buggyWildcardPermittedCheck ∧
    ¬ WildcardExcludedPeerSafe Historical.H02.buggyWildcardExcludedPeerCheck ∧
    ¬ PathBudgetSafe Historical.H03.buggyPathBudgetCheck ∧
    ¬ Pkcs7UniformErrorSafe Historical.H04.buggyPkcs7DecryptCode ∧
    ¬ EccSubgroupSafe Historical.H05.buggyEccSubgroupCheck ∧
    ¬ FfiContiguousBufferSafe Historical.H06.buggyFfiContiguousBufferCheck ∧
    ¬ NameConstraintLatticeSafe Mutants.M01.buggyNcLatticeCheck ∧
    ¬ FfiNoOverlapSafe Mutants.M02.buggyFfiNoOverlapCheck :=
  allEightBugsDisproved

example :
    ∃ s, Reachable (x509PathBuildSysReverted 2 8) s ∧ s.budgetViolated = true :=
  Historical.H03.reverted_transsys_reaches_budget_violation

/-! ### Part 3: 8 Historical/Mutant Disproof Mirrors + Pairwise Oracle Non-Interference -/

example : ¬ WildcardPermittedSafe Historical.H01.buggyWildcardPermittedCheck := Historical.H01.buggy_not_safe
example : ¬ WildcardExcludedPeerSafe Historical.H02.buggyWildcardExcludedPeerCheck := Historical.H02.buggy_not_safe
example : ¬ PathBudgetSafe Historical.H03.buggyPathBudgetCheck := Historical.H03.buggy_not_safe
example : ¬ Pkcs7UniformErrorSafe Historical.H04.buggyPkcs7DecryptCode := Historical.H04.buggy_not_safe
example : ¬ EccSubgroupSafe Historical.H05.buggyEccSubgroupCheck := Historical.H05.buggy_not_safe
example : ¬ FfiContiguousBufferSafe Historical.H06.buggyFfiContiguousBufferCheck := Historical.H06.buggy_not_safe
example : ¬ NameConstraintLatticeSafe Mutants.M01.buggyNcLatticeCheck := Mutants.M01.buggy_not_safe
example : ¬ FfiNoOverlapSafe Mutants.M02.buggyFfiNoOverlapCheck := Mutants.M02.buggy_not_safe
example :
    ∀ (i j : Nat) (hi : i < allAttackerFailureInputs.length)
      (hj : j < allAttackerFailureInputs.length), i < j →
      let a := allAttackerFailureInputs[i]'hi
      let b := allAttackerFailureInputs[j]'hj
      pkcs7DecryptUniformCode a.1 a.2.1 a.2.2 false =
      pkcs7DecryptUniformCode b.1 b.2.1 b.2.2 false :=
  pkcs7_all_failing_pairs_indistinguishable

/-! ### Part 4: Kernel Axiom Ceiling Pins (`39` pins, `<= {propext}`) -/

/-- info: 'PycaCryptoCodeCert.Proofs.X509NameConstraints.p1_all_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.Proofs.X509NameConstraints.p1_all_safe

/-- info: 'PycaCryptoCodeCert.Proofs.X509PathBudget.p2_all_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.Proofs.X509PathBudget.p2_all_safe

/-- info: 'PycaCryptoCodeCert.Proofs.Pkcs7UniformError.p3_all_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.Proofs.Pkcs7UniformError.p3_all_safe

/-- info: 'PycaCryptoCodeCert.Proofs.EccSubgroupAndBuffer.p4_all_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.Proofs.EccSubgroupAndBuffer.p4_all_safe

/-- info: 'PycaCryptoCodeCert.Proofs.Compositional.allEightPycaCryptoInvariants_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.Proofs.Compositional.allEightPycaCryptoInvariants_sound

/-- info: 'PycaCryptoCodeCert.Proofs.Compositional.compositional_4pillar_end_to_end_safe' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.Proofs.Compositional.compositional_4pillar_end_to_end_safe

/-- info: 'PycaCryptoCodeCert.Proofs.Compositional.antiGoodhart_dual_tcb_monotonicity' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.Proofs.Compositional.antiGoodhart_dual_tcb_monotonicity

/-- info: 'PycaCryptoCodeCert.Proofs.Compositional.eightCaseBoundaryZip_exact' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.Proofs.Compositional.eightCaseBoundaryZip_exact

/-- info: 'PycaCryptoCodeCert.BugInjection.allEightBugsDisproved' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.BugInjection.allEightBugsDisproved

/-- info: 'PycaCryptoCodeCert.Proofs.X509NameConstraints.wildcardPermitted_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.Proofs.X509NameConstraints.wildcardPermitted_safe

/-- info: 'PycaCryptoCodeCert.Proofs.X509NameConstraints.wildcardExcludedPeer_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.Proofs.X509NameConstraints.wildcardExcludedPeer_safe

/-- info: 'PycaCryptoCodeCert.Proofs.X509NameConstraints.ncLattice_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.Proofs.X509NameConstraints.ncLattice_safe

/-- info: 'PycaCryptoCodeCert.Proofs.X509NameConstraints.dnsConstraintPermits_wildcard_covers_all_hosts' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.Proofs.X509NameConstraints.dnsConstraintPermits_wildcard_covers_all_hosts

/-- info: 'PycaCryptoCodeCert.Proofs.X509NameConstraints.dnsConstraintPermits_rejects_narrower_constraint' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.Proofs.X509NameConstraints.dnsConstraintPermits_rejects_narrower_constraint

/-- info: 'PycaCryptoCodeCert.Proofs.X509NameConstraints.dnsConstraintExcludes_direct_child_wildcard' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.Proofs.X509NameConstraints.dnsConstraintExcludes_direct_child_wildcard

/-- info: 'PycaCryptoCodeCert.Proofs.X509NameConstraints.ncCheckAllSans_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.Proofs.X509NameConstraints.ncCheckAllSans_sound

/-- info: 'PycaCryptoCodeCert.Proofs.X509PathBudget.pathBudget_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.Proofs.X509PathBudget.pathBudget_safe

/-- info: 'PycaCryptoCodeCert.Proofs.X509PathBudget.dedupVisitBound_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.Proofs.X509PathBudget.dedupVisitBound_sound

/-- info: 'PycaCryptoCodeCert.Proofs.X509PathBudget.x509PathBuildSys_safe_all_reachable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.Proofs.X509PathBudget.x509PathBuildSys_safe_all_reachable

/-- info: 'PycaCryptoCodeCert.Proofs.X509PathBudget.defaultBudget_never_exceeded' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.Proofs.X509PathBudget.defaultBudget_never_exceeded

/-- info: 'PycaCryptoCodeCert.Proofs.Pkcs7UniformError.pkcs7UniformError_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.Proofs.Pkcs7UniformError.pkcs7UniformError_safe

/-- info: 'PycaCryptoCodeCert.Proofs.Pkcs7UniformError.pkcs7_zero_bleichenbacher_oracle' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.Proofs.Pkcs7UniformError.pkcs7_zero_bleichenbacher_oracle

/-- info: 'PycaCryptoCodeCert.Proofs.Pkcs7UniformError.pkcs7_all_failing_pairs_indistinguishable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.Proofs.Pkcs7UniformError.pkcs7_all_failing_pairs_indistinguishable

/-- info: 'PycaCryptoCodeCert.Proofs.EccSubgroupAndBuffer.eccOrder_prime_of_subgroup_check' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.Proofs.EccSubgroupAndBuffer.eccOrder_prime_of_subgroup_check

/-- info: 'PycaCryptoCodeCert.Proofs.EccSubgroupAndBuffer.eccSubgroup_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.Proofs.EccSubgroupAndBuffer.eccSubgroup_safe

/-- info: 'PycaCryptoCodeCert.Proofs.EccSubgroupAndBuffer.ffiContiguousBuffer_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.Proofs.EccSubgroupAndBuffer.ffiContiguousBuffer_safe

/-- info: 'PycaCryptoCodeCert.Proofs.EccSubgroupAndBuffer.ffiContiguous_elem_in_bounds' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.Proofs.EccSubgroupAndBuffer.ffiContiguous_elem_in_bounds

/-- info: 'PycaCryptoCodeCert.Proofs.EccSubgroupAndBuffer.ffiNoOverlap_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.Proofs.EccSubgroupAndBuffer.ffiNoOverlap_safe

/-- info: 'PycaCryptoCodeCert.Proofs.EccSubgroupAndBuffer.ffiNoOverlap_implies_spansDisjoint' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.Proofs.EccSubgroupAndBuffer.ffiNoOverlap_implies_spansDisjoint

/-- info: 'PycaCryptoCodeCert.Proofs.EccSubgroupAndBuffer.ffiAlignedBuf_safe' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.Proofs.EccSubgroupAndBuffer.ffiAlignedBuf_safe

/-- info: 'PycaCryptoCodeCert.BugInjection.Historical.H01.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.BugInjection.Historical.H01.buggy_not_safe

/-- info: 'PycaCryptoCodeCert.BugInjection.Historical.H02.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.BugInjection.Historical.H02.buggy_not_safe

/-- info: 'PycaCryptoCodeCert.BugInjection.Historical.H03.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.BugInjection.Historical.H03.buggy_not_safe

/-- info: 'PycaCryptoCodeCert.BugInjection.Historical.H03.reverted_transsys_reaches_budget_violation' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.BugInjection.Historical.H03.reverted_transsys_reaches_budget_violation

/-- info: 'PycaCryptoCodeCert.BugInjection.Historical.H04.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.BugInjection.Historical.H04.buggy_not_safe

/-- info: 'PycaCryptoCodeCert.BugInjection.Historical.H05.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.BugInjection.Historical.H05.buggy_not_safe

/-- info: 'PycaCryptoCodeCert.BugInjection.Historical.H06.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.BugInjection.Historical.H06.buggy_not_safe

/-- info: 'PycaCryptoCodeCert.BugInjection.Mutants.M01.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.BugInjection.Mutants.M01.buggy_not_safe

/-- info: 'PycaCryptoCodeCert.BugInjection.Mutants.M02.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms PycaCryptoCodeCert.BugInjection.Mutants.M02.buggy_not_safe
