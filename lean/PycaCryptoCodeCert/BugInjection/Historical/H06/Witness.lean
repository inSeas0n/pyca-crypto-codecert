/-
  PycaCryptoCodeCert.BugInjection.Historical.H06.Witness — Unpatched Model (CVE-2026-39892)
  Models pre-v46.0.7 `_extract_buffer_length` (`src/rust/src/buf.rs`): omits `buf.is_c_contiguous()`,
  accepting reversed slices (`buf[::-1]`, `strideNeg = true`) and strided views (`buf[::2]`,
  `stride = 2 ≠ itemsize = 1`), causing out-of-bounds memory access (`W6`).
-/
import Vendor.ConstellationCoreSingle

namespace PycaCryptoCodeCert.BugInjection.Historical.H06

open ConstellationCore.ByteSec

/-- Reverted `_extract_buffer_length` (`buf.rs` prior to v46.0.7): enforces only writable check
    and nominal byte span while omitting `is_c_contiguous()` (`strideNeg` & `stride = itemsize`). -/
def buggyFfiContiguousBufferCheck
    (reqMut isReadonly _strideNeg : Bool) (_stride itemsize baseOff elemLen bufCap : Nat) : Bool :=
  (!(reqMut && isReadonly)) &&
  decide (0 < itemsize) &&
  sliceInBounds baseOff (elemLen * itemsize) bufCap

def witnessStride : Nat := 1
def witnessItemsize : Nat := 1
def witnessBaseOff : Nat := 0
def witnessElemLen : Nat := 16
def witnessBufCap : Nat := 16

end PycaCryptoCodeCert.BugInjection.Historical.H06
