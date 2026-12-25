/-
  PycaCryptoCodeCert.BugInjection.Historical.H06.NonVacuity — Witness Divergence (CVE-2026-39892)
-/
import PycaCryptoCodeCert.Spec.EccSubgroupAndBuffer
import PycaCryptoCodeCert.BugInjection.Historical.H06.Witness

namespace PycaCryptoCodeCert.BugInjection.Historical.H06

open PycaCryptoCodeCert.Spec.EccSubgroupAndBuffer

theorem witness_patched_false :
    ffiContiguousBufferCheck false false true witnessStride witnessItemsize witnessBaseOff witnessElemLen witnessBufCap = false := rfl

theorem witness_buggy_true :
    buggyFfiContiguousBufferCheck false false true witnessStride witnessItemsize witnessBaseOff witnessElemLen witnessBufCap = true := rfl

theorem witness_diverges :
    ffiContiguousBufferCheck false false true witnessStride witnessItemsize witnessBaseOff witnessElemLen witnessBufCap ≠
    buggyFfiContiguousBufferCheck false false true witnessStride witnessItemsize witnessBaseOff witnessElemLen witnessBufCap := by decide

end PycaCryptoCodeCert.BugInjection.Historical.H06
