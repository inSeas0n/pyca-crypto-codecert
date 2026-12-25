/-
  PycaCryptoCodeCert.BugInjection.Mutants.M02.NonVacuity — Witness Divergence (`check_no_overlap`)
-/
import PycaCryptoCodeCert.Spec.EccSubgroupAndBuffer
import PycaCryptoCodeCert.BugInjection.Mutants.M02.Witness

namespace PycaCryptoCodeCert.BugInjection.Mutants.M02

open PycaCryptoCodeCert.Spec.EccSubgroupAndBuffer

theorem witness_patched_false :
    ffiNoOverlapCheck witnessDStart witnessDLen witnessBStart witnessBLen = false := rfl

theorem witness_buggy_true :
    buggyFfiNoOverlapCheck witnessDStart witnessDLen witnessBStart witnessBLen = true := rfl

theorem witness_diverges :
    ffiNoOverlapCheck witnessDStart witnessDLen witnessBStart witnessBLen ≠
    buggyFfiNoOverlapCheck witnessDStart witnessDLen witnessBStart witnessBLen := by decide

end PycaCryptoCodeCert.BugInjection.Mutants.M02
