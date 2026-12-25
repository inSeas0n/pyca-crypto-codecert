/-
  PycaCryptoCodeCert.Spec.VectorSchema — Deterministic 176-Vector Golden Parity Suite
  Emits 176 deterministic vectors (22 per invariant across H01–H06 + M01–M02; 88 accept + 88 reject)
  evaluated directly by the Pure-Init Lean 4.37.0 Tier-2 models for bit-for-bit differential
  parity against live Rust (`cryptography-x509-verification` + extracted kernels) and live
  Python (`cryptography==51.0.1`).
-/
import PycaCryptoCodeCert.Spec.X509NameConstraints
import PycaCryptoCodeCert.Spec.X509PathBudget
import PycaCryptoCodeCert.Spec.Pkcs7UniformError
import PycaCryptoCodeCert.Spec.EccSubgroupAndBuffer

namespace PycaCryptoCodeCert.Spec.VectorSchema

open PycaCryptoCodeCert.Spec.X509NameConstraints
open PycaCryptoCodeCert.Spec.X509PathBudget
open PycaCryptoCodeCert.Spec.Pkcs7UniformError
open PycaCryptoCodeCert.Spec.EccSubgroupAndBuffer

structure GoldenVector where
  id : String
  caseId : String
  pillar : String
  advisory : String
  expectedOk : Bool
  expectedCode : Nat
  p0 : Nat
  p1 : Nat
  p2 : Nat
  p3 : Nat
  p4 : Nat
  b0 : Bool
  b1 : Bool
  b2 : Bool
  s0 : String
  s1 : String
  s2 : String
deriving Repr

private def boolNum (b : Bool) : Nat := if b then 1 else 0

private def mkH01 (idx permD baseD : Nat) (isW suf : Bool) (cDns sanDns : String) : GoldenVector :=
  let ok := wildcardPermittedCheck permD baseD isW suf
  { id := s!"H01_{idx}", caseId := "H01", pillar := "P1", advisory := "CVE-2026-69248",
    expectedOk := ok, expectedCode := boolNum ok,
    p0 := permD, p1 := baseD, p2 := 0, p3 := 0, p4 := 0,
    b0 := isW, b1 := suf, b2 := false, s0 := cDns, s1 := sanDns, s2 := "" }

private def mkH02 (idx exclD baseD : Nat) (isW baseSuf childPar : Bool) (eDns sanDns : String) : GoldenVector :=
  -- `expectedOk = true` means SAN is ALLOWED (i.e. NOT excluded); `expectedCode = 1` iff excluded.
  let excl := wildcardExcludedPeerCheck exclD baseD isW baseSuf childPar
  { id := s!"H02_{idx}", caseId := "H02", pillar := "P1", advisory := "CVE-2026-34073",
    expectedOk := !excl, expectedCode := boolNum excl,
    p0 := exclD, p1 := baseD, p2 := 0, p3 := 0, p4 := 0,
    b0 := isW, b1 := baseSuf, b2 := childPar, s0 := eDns, s1 := sanDns, s2 := "" }

private def mkH03 (idx sigUsed sigLim curD maxD : Nat) (tag : String) : GoldenVector :=
  let ok := pathBudgetCheck sigUsed sigLim curD maxD
  { id := s!"H03_{idx}", caseId := "H03", pillar := "P2", advisory := "CVE-2026-69249",
    expectedOk := ok, expectedCode := boolNum ok,
    p0 := sigUsed, p1 := sigLim, p2 := curD, p3 := maxD, p4 := 0,
    b0 := false, b1 := false, b2 := false, s0 := tag, s1 := "", s2 := "" }

private def mkH04 (idx : Nat) (rsaOk lenOk symOk callerErr : Bool) (encMode tag : String) (keyBytes : Nat) : GoldenVector :=
  let code := pkcs7DecryptUniformCode rsaOk lenOk symOk callerErr
  let ok := decide (code = 0)
  { id := s!"H04_{idx}", caseId := "H04", pillar := "P3", advisory := "CVE-2026-69247",
    expectedOk := ok, expectedCode := code,
    p0 := keyBytes, p1 := code, p2 := 0, p3 := 0, p4 := 0,
    b0 := rsaOk, b1 := lenOk, b2 := symOk, s0 := encMode, s1 := tag,
    s2 := if callerErr then "caller_err" else "attacker_input" }

private def mkH05 (idx cofactor : Nat) (isInf primeOk : Bool) (curveName pointKind : String) : GoldenVector :=
  let ok := eccSubgroupCheck cofactor isInf primeOk
  { id := s!"H05_{idx}", caseId := "H05", pillar := "P4", advisory := "CVE-2026-26007",
    expectedOk := ok, expectedCode := boolNum ok,
    p0 := cofactor, p1 := 0, p2 := 0, p3 := 0, p4 := 0,
    b0 := isInf, b1 := primeOk, b2 := false, s0 := curveName, s1 := pointKind, s2 := "" }

private def mkH06 (idx : Nat) (reqMut isRo sNeg : Bool) (stride itemSz baseOff eLen cap : Nat) (bufKind : String) : GoldenVector :=
  let ok := ffiContiguousBufferCheck reqMut isRo sNeg stride itemSz baseOff eLen cap
  { id := s!"H06_{idx}", caseId := "H06", pillar := "P4", advisory := "CVE-2026-39892",
    expectedOk := ok, expectedCode := boolNum ok,
    p0 := stride, p1 := itemSz, p2 := baseOff, p3 := eLen, p4 := cap,
    b0 := reqMut, b1 := isRo, b2 := sNeg, s0 := bufKind, s1 := "", s2 := "" }

private def mkM01 (idx : Nat) (hasPerm inPerm inExcl : Bool) (permDns exclDns sanDns : String) : GoldenVector :=
  let ok := ncLatticeCheck hasPerm inPerm inExcl
  { id := s!"M01_{idx}", caseId := "M01", pillar := "P1", advisory := "MUTANT-M01-RFC5280-EXCL",
    expectedOk := ok, expectedCode := boolNum ok,
    p0 := 0, p1 := 0, p2 := 0, p3 := 0, p4 := 0,
    b0 := hasPerm, b1 := inPerm, b2 := inExcl, s0 := permDns, s1 := exclDns, s2 := sanDns }

private def mkM02 (idx dStart dLen bStart bLen : Nat) (tag : String) : GoldenVector :=
  let ok := ffiNoOverlapCheck dStart dLen bStart bLen
  { id := s!"M02_{idx}", caseId := "M02", pillar := "P4", advisory := "MUTANT-M02-OVERLAP-BUF",
    expectedOk := ok, expectedCode := boolNum ok,
    p0 := dStart, p1 := dLen, p2 := bStart, p3 := bLen, p4 := 64,
    b0 := false, b1 := false, b2 := false, s0 := tag, s1 := "", s2 := "" }

def h01Vectors : List GoldenVector :=
  [ mkH01 1  1 2 true  true  "com"             "*.example.com",
    mkH01 2  2 2 true  true  "example.com"     "*.example.com",
    mkH01 3  1 3 true  true  "com"             "*.sub.example.com",
    mkH01 4  2 3 true  true  "example.com"     "*.sub.example.com",
    mkH01 5  3 3 true  true  "sub.example.com" "*.sub.example.com",
    mkH01 6  1 3 true  true  "net"             "*.api.service.net",
    mkH01 7  2 3 true  true  "service.net"     "*.api.service.net",
    mkH01 8  1 2 false true  "com"             "example.com",
    mkH01 9  2 3 false true  "example.com"     "foo.example.com",
    mkH01 10 3 3 false true  "foo.example.com" "foo.example.com",
    mkH01 11 3 4 false true  "foo.example.com" "a.foo.example.com",
    mkH01 12 3 2 true  true  "foo.example.com" "*.example.com",
    mkH01 13 3 2 true  true  "bar.example.com" "*.example.com",
    mkH01 14 4 3 true  true  "a.sub.example.com" "*.sub.example.com",
    mkH01 15 4 2 true  true  "x.y.example.com" "*.example.com",
    mkH01 16 3 2 true  true  "api.service.net" "*.service.net",
    mkH01 17 1 2 true  false "org"             "*.example.com",
    mkH01 18 2 2 true  false "other.com"       "*.example.com",
    mkH01 19 2 2 true  false "badexample.com"  "*.example.com",
    mkH01 20 3 3 false false "foo.example.com" "bar.example.com",
    mkH01 21 2 1 false true  "example.com"     "com",
    mkH01 22 3 2 false true  "sub.example.com" "example.com" ]

def h02Vectors : List GoldenVector :=
  [ mkH02 1  4 2 true  false false "baz.bar.example.com"   "*.example.com",
    mkH02 2  5 3 true  false false "a.b.sub.example.com"   "*.sub.example.com",
    mkH02 3  1 2 true  false false "org"                   "*.example.com",
    mkH02 4  2 2 true  false false "other.com"             "*.example.com",
    mkH02 5  2 2 true  false false "badexample.com"        "*.example.com",
    mkH02 6  3 2 true  false false "foo.other.com"         "*.example.com",
    mkH02 7  3 2 true  false false "bar.example.net"       "*.example.com",
    mkH02 8  1 2 false false false "net"                   "example.com",
    mkH02 9  3 3 false false false "foo.example.com"       "bar.example.com",
    mkH02 10 3 2 false false false "foo.example.com"       "example.com",
    mkH02 11 4 3 false false false "a.b.example.com"       "b.example.com",
    mkH02 12 3 2 true  false true  "bar.example.com"       "*.example.com",
    mkH02 13 3 2 true  false true  "admin.example.com"     "*.example.com",
    mkH02 14 4 3 true  false true  "edge.sub.example.com"  "*.sub.example.com",
    mkH02 15 3 2 true  false true  "pay.service.net"       "*.service.net",
    mkH02 16 1 2 true  true  false "com"                   "*.example.com",
    mkH02 17 2 2 true  true  false "example.com"           "*.example.com",
    mkH02 18 1 3 true  true  false "com"                   "*.sub.example.com",
    mkH02 19 2 3 true  true  false "example.com"           "*.sub.example.com",
    mkH02 20 3 3 true  true  false "sub.example.com"       "*.sub.example.com",
    mkH02 21 2 3 false true  false "example.com"           "foo.example.com",
    mkH02 22 3 3 false true  false "bar.example.com"       "bar.example.com" ]

def h03Vectors : List GoldenVector :=
  [ mkH03 1  0    128 0  8 "root_direct",
    mkH03 2  1    128 1  8 "single_intermediate",
    mkH03 3  2    128 2  8 "two_intermediates",
    mkH03 4  16   128 4  8 "mid_budget_ok",
    mkH03 5  64   128 6  8 "half_budget_ok",
    mkH03 6  127  128 8  8 "last_budget_slot_ok",
    mkH03 7  0    1   0  0 "min_budget_1_depth_0",
    mkH03 8  3    4   2  2 "tight_budget_4",
    mkH03 9  7    8   3  4 "tight_budget_8",
    mkH03 10 15   16  5  8 "tight_budget_16",
    mkH03 11 120  128 7  8 "near_limit_ok",
    mkH03 12 128  128 0  8 "sig_budget_exhausted_at_128",
    mkH03 13 128  128 2  8 "dup_loop_exhausts_128",
    mkH03 14 129  128 1  8 "sig_budget_over_by_1",
    mkH03 15 256  128 4  8 "dup_loop_256_blocked",
    mkH03 16 1024 128 8  8 "dup_loop_1024_blocked",
    mkH03 17 0    0   0  8 "zero_sig_budget",
    mkH03 18 1    1   0  8 "unit_budget_exhausted",
    mkH03 19 10   128 9  8 "depth_9_exceeds_8",
    mkH03 20 0    128 1  0 "depth_1_exceeds_0",
    mkH03 21 5    128 16 8 "depth_16_exceeds_8",
    mkH03 22 128  128 9  8 "both_budget_and_depth_exceeded" ]

def h04Vectors : List GoldenVector :=
  [ mkH04 1  true  true  true  false "DER"   "aes128_valid_binary"      16,
    mkH04 2  true  true  true  false "DER"   "aes256_valid_binary"      32,
    mkH04 3  true  true  true  false "PEM"   "aes128_valid_pem"         16,
    mkH04 4  true  true  true  false "PEM"   "aes256_valid_pem"         32,
    mkH04 5  true  true  true  false "SMIME" "aes128_valid_smime"       16,
    mkH04 6  true  true  true  false "SMIME" "aes256_valid_smime"       32,
    mkH04 7  true  true  true  false "DER"   "aes128_valid_text"        16,
    mkH04 8  true  true  true  false "PEM"   "aes128_valid_text_pem"    16,
    mkH04 9  true  true  true  false "SMIME" "aes256_valid_text_smime"  32,
    mkH04 10 true  true  true  false "DER"   "aes128_short_payload"     16,
    mkH04 11 true  true  true  false "DER"   "aes256_multiblock"        32,
    mkH04 12 false false false false "DER"   "rsa_bad_padding_zeros"    16,
    mkH04 13 false true  true  false "DER"   "rsa_bad_padding_ff"       16,
    mkH04 14 false false true  false "DER"   "rsa_corrupted_bit0"       16,
    mkH04 15 true  false false false "DER"   "rsa_valid_len15_wrong"    16,
    mkH04 16 true  false true  false "DER"   "rsa_valid_len17_wrong"    16,
    mkH04 17 true  false true  false "DER"   "rsa_valid_len32_for_128"  16,
    mkH04 18 true  false false false "DER"   "rsa_valid_len16_for_256"  32,
    mkH04 19 true  true  false false "DER"   "rsa_valid_wrong_16B_key"  16,
    mkH04 20 true  true  false false "DER"   "rsa_valid_wrong_32B_key"  32,
    mkH04 21 false false false true  "DER"   "caller_type_error_key"    16,
    mkH04 22 true  true  true  true  "DER"   "caller_type_error_custom" 32 ]

def h05Vectors : List GoldenVector :=
  [ mkH05 1  1 false true  "secp256r1"      "valid_gen_1",
    mkH05 2  1 false true  "secp256r1"      "valid_gen_2",
    mkH05 3  1 false true  "secp256r1"      "valid_compressed",
    mkH05 4  1 false true  "secp384r1"      "valid_gen_1",
    mkH05 5  1 false true  "secp384r1"      "valid_compressed",
    mkH05 6  1 false true  "secp521r1"      "valid_gen_1",
    mkH05 7  1 false true  "secp521r1"      "valid_compressed",
    mkH05 8  1 false true  "secp256k1"      "valid_gen_1",
    mkH05 9  1 false true  "brainpoolP256r1" "valid_gen_1",
    mkH05 10 1 false true  "brainpoolP384r1" "valid_gen_1",
    mkH05 11 1 false true  "brainpoolP512r1" "valid_gen_1",
    mkH05 12 2 false false "sect163k1"      "sect_cofactor2_small_sub",
    mkH05 13 2 false false "sect233r1"      "sect_cofactor2_small_sub",
    mkH05 14 4 false false "sect233k1"      "sect_cofactor4_small_sub",
    mkH05 15 2 false false "sect283r1"      "sect_cofactor2_small_sub",
    mkH05 16 4 false false "sect283k1"      "sect_cofactor4_small_sub",
    mkH05 17 2 false false "sect409r1"      "sect_cofactor2_small_sub",
    mkH05 18 4 false false "sect571k1"      "sect_cofactor4_small_sub",
    mkH05 19 1 true  false "secp256r1"      "point_at_infinity",
    mkH05 20 1 true  false "secp384r1"      "point_at_infinity",
    mkH05 21 1 false false "secp256r1"      "off_curve_point",
    mkH05 22 1 false false "secp384r1"      "off_curve_point" ]

def h06Vectors : List GoldenVector :=
  [ mkH06 1  false true  false 1 1 0 0  0  "bytes_empty",
    mkH06 2  false true  false 1 1 0 1  1  "bytes_len1",
    mkH06 3  false true  false 1 1 0 16 16 "bytes_len16",
    mkH06 4  false true  false 1 1 0 64 64 "bytes_len64",
    mkH06 5  false false false 1 1 0 16 16 "bytearray_ro_ok",
    mkH06 6  true  false false 1 1 0 16 16 "bytearray_mut_16",
    mkH06 7  true  false false 1 1 0 32 32 "bytearray_mut_32",
    mkH06 8  false true  false 1 1 2 8  16 "mv_bytes_subslice",
    mkH06 9  true  false false 1 1 4 16 32 "mv_bytearray_subslice",
    mkH06 10 false false false 1 1 0 16 16 "mv_2d_4x4_contig",
    mkH06 11 false false false 1 1 0 32 32 "mv_2d_4x8_contig",
    mkH06 12 false false true  1 1 0 16 16 "mv_reversed_step_neg1",
    mkH06 13 false true  true  1 1 0 16 16 "mv_bytes_reversed",
    mkH06 14 false false false 2 1 0 8  16 "mv_strided_step2",
    mkH06 15 false false false 3 1 0 8  24 "mv_strided_step3",
    mkH06 16 false false false 2 1 1 7  16 "mv_offset_strided_step2",
    mkH06 17 false false true  2 1 0 8  16 "mv_reversed_step_neg2",
    mkH06 18 false false true  4 1 0 16 16 "mv_2d_4x4_row_reversed",
    mkH06 19 false false false 2 1 0 8  16 "mv_2d_4x4_col_strided",
    mkH06 20 true  true  false 1 1 0 16 16 "mut_rejects_readonly_bytes",
    mkH06 21 true  true  false 1 1 0 16 16 "mut_rejects_readonly_mv",
    mkH06 22 true  false false 1 1 0 16 4  "mut_rejects_undersized_cap" ]

def m01Vectors : List GoldenVector :=
  [ mkM01 1  true  true  false "example.com"     ""                    "foo.example.com",
    mkM01 2  true  true  false "example.com"     ""                    "*.example.com",
    mkM01 3  true  true  false "com"             "org"                 "app.example.com",
    mkM01 4  true  true  false "example.com"     "bad.example.com"     "good.example.com",
    mkM01 5  true  true  false "example.com"     "other.net"           "*.example.com",
    mkM01 6  false false false ""                ""                    "any.example.org",
    mkM01 7  false false false ""                "blocked.org"         "ok.example.com",
    mkM01 8  false false false ""                "bad.example.com"     "good.example.com",
    mkM01 9  true  true  false "sub.example.com" "other.example.com"   "a.sub.example.com",
    mkM01 10 true  true  false "net"             "evil.net"            "safe.net",
    mkM01 11 false false false ""                "baz.bar.example.com" "*.example.com",
    mkM01 12 true  true  true  "example.com"     "example.com"         "foo.example.com",
    mkM01 13 true  true  true  "example.com"     "bar.example.com"     "bar.example.com",
    mkM01 14 true  true  true  "example.com"     "bar.example.com"     "*.example.com",
    mkM01 15 true  true  true  "com"             "example.com"         "*.example.com",
    mkM01 16 true  true  true  "com"             "sub.example.com"     "a.sub.example.com",
    mkM01 17 false false true  ""                "example.com"         "foo.example.com",
    mkM01 18 false false true  ""                "bar.example.com"     "*.example.com",
    mkM01 19 true  false false "example.com"     ""                    "other.org",
    mkM01 20 true  false false "foo.example.com" ""                    "*.example.com",
    mkM01 21 true  false true  "example.com"     "evil.org"            "evil.org",
    mkM01 22 true  true  true  "net"             "pay.service.net"     "*.service.net" ]

def m02Vectors : List GoldenVector :=
  [ mkM02 1  0  0  0  16 "empty_data_disjoint",
    mkM02 2  0  16 0  0  "empty_out_disjoint",
    mkM02 3  0  0  0  0  "both_empty_disjoint",
    mkM02 4  0  16 16 16 "adjacent_right_disjoint",
    mkM02 5  16 16 0  16 "adjacent_left_disjoint",
    mkM02 6  0  16 32 16 "separated_right_disjoint",
    mkM02 7  32 16 0  16 "separated_left_disjoint",
    mkM02 8  4  16 20 16 "offset_adjacent_disjoint",
    mkM02 9  0  16 16 32 "asym_adjacent_disjoint",
    mkM02 10 32 32 0  16 "high_disjoint",
    mkM02 11 8  16 24 16 "mid_adjacent_disjoint",
    mkM02 12 0  16 0  16 "exact_same_overlap",
    mkM02 13 0  16 4  16 "partial_right_overlap_m02",
    mkM02 14 4  16 0  16 "partial_left_overlap",
    mkM02 15 0  16 15 16 "tail_1byte_overlap",
    mkM02 16 15 16 0  16 "head_1byte_overlap",
    mkM02 17 0  32 8  16 "out_inside_data_overlap",
    mkM02 18 8  16 0  32 "data_inside_out_overlap",
    mkM02 19 0  16 1  16 "shift_by_1_overlap",
    mkM02 20 1  16 0  16 "shift_neg1_overlap",
    mkM02 21 16 16 24 16 "mid_partial_overlap",
    mkM02 22 0  32 16 32 "half_block_overlap" ]

def allGoldenVectors : List GoldenVector :=
  h01Vectors ++ h02Vectors ++ h03Vectors ++ h04Vectors ++
  h05Vectors ++ h06Vectors ++ m01Vectors ++ m02Vectors

def countOk : List GoldenVector → Nat
  | [] => 0
  | v :: vs => (if v.expectedOk then 1 else 0) + countOk vs

def countReject : List GoldenVector → Nat
  | [] => 0
  | v :: vs => (if v.expectedOk then 0 else 1) + countReject vs

private theorem countOk_append : ∀ xs ys : List GoldenVector, countOk (xs ++ ys) = countOk xs + countOk ys
  | [], ys => (Nat.zero_add (countOk ys)).symm
  | x :: xs, ys => by
      change (if x.expectedOk then 1 else 0) + countOk (xs ++ ys) =
             ((if x.expectedOk then 1 else 0) + countOk xs) + countOk ys
      rw [countOk_append xs ys, Nat.add_assoc]

private theorem countReject_append : ∀ xs ys : List GoldenVector, countReject (xs ++ ys) = countReject xs + countReject ys
  | [], ys => (Nat.zero_add (countReject ys)).symm
  | x :: xs, ys => by
      change (if x.expectedOk then 0 else 1) + countReject (xs ++ ys) =
             ((if x.expectedOk then 0 else 1) + countReject xs) + countReject ys
      rw [countReject_append xs ys, Nat.add_assoc]

private theorem h01_len : h01Vectors.length = 22 := rfl
private theorem h02_len : h02Vectors.length = 22 := rfl
private theorem h03_len : h03Vectors.length = 22 := rfl
private theorem h04_len : h04Vectors.length = 22 := rfl
private theorem h05_len : h05Vectors.length = 22 := rfl
private theorem h06_len : h06Vectors.length = 22 := rfl
private theorem m01_len : m01Vectors.length = 22 := rfl
private theorem m02_len : m02Vectors.length = 22 := rfl

private theorem h01_ok : countOk h01Vectors = 11 := rfl
private theorem h02_ok : countOk h02Vectors = 11 := rfl
private theorem h03_ok : countOk h03Vectors = 11 := rfl
private theorem h04_ok : countOk h04Vectors = 11 := rfl
private theorem h05_ok : countOk h05Vectors = 11 := rfl
private theorem h06_ok : countOk h06Vectors = 11 := rfl
private theorem m01_ok : countOk m01Vectors = 11 := rfl
private theorem m02_ok : countOk m02Vectors = 11 := rfl

private theorem h01_rej : countReject h01Vectors = 11 := rfl
private theorem h02_rej : countReject h02Vectors = 11 := rfl
private theorem h03_rej : countReject h03Vectors = 11 := rfl
private theorem h04_rej : countReject h04Vectors = 11 := rfl
private theorem h05_rej : countReject h05Vectors = 11 := rfl
private theorem h06_rej : countReject h06Vectors = 11 := rfl
private theorem m01_rej : countReject m01Vectors = 11 := rfl
private theorem m02_rej : countReject m02Vectors = 11 := rfl

theorem allGoldenVectors_length : allGoldenVectors.length = 176 := by
  unfold allGoldenVectors
  rw [List.length_append, List.length_append, List.length_append, List.length_append,
      List.length_append, List.length_append, List.length_append,
      h01_len, h02_len, h03_len, h04_len, h05_len, h06_len, m01_len, m02_len]

theorem allGoldenVectors_ok_count : countOk allGoldenVectors = 88 := by
  unfold allGoldenVectors
  rw [countOk_append, countOk_append, countOk_append, countOk_append,
      countOk_append, countOk_append, countOk_append,
      h01_ok, h02_ok, h03_ok, h04_ok, h05_ok, h06_ok, m01_ok, m02_ok]

theorem allGoldenVectors_reject_count : countReject allGoldenVectors = 88 := by
  unfold allGoldenVectors
  rw [countReject_append, countReject_append, countReject_append, countReject_append,
      countReject_append, countReject_append, countReject_append,
      h01_rej, h02_rej, h03_rej, h04_rej, h05_rej, h06_rej, m01_rej, m02_rej]

private def jsonBool (b : Bool) : String := if b then "true" else "false"

private def vectorToJson (v : GoldenVector) : String :=
  "    {" ++
  s!"\"id\": \"{v.id}\", " ++
  s!"\"case_id\": \"{v.caseId}\", " ++
  s!"\"pillar\": \"{v.pillar}\", " ++
  s!"\"advisory\": \"{v.advisory}\", " ++
  s!"\"expected_ok\": {jsonBool v.expectedOk}, " ++
  s!"\"expected_code\": {v.expectedCode}, " ++
  s!"\"p0\": {v.p0}, \"p1\": {v.p1}, \"p2\": {v.p2}, \"p3\": {v.p3}, \"p4\": {v.p4}, " ++
  s!"\"b0\": {jsonBool v.b0}, \"b1\": {jsonBool v.b1}, \"b2\": {jsonBool v.b2}, " ++
  s!"\"s0\": \"{v.s0}\", \"s1\": \"{v.s1}\", \"s2\": \"{v.s2}\"" ++
  "}"

private def joinLines : List String → String
  | [] => ""
  | [x] => x
  | x :: xs => x ++ ",\n" ++ joinLines xs

def emitGoldenVectorsJson : String :=
  let vecs := allGoldenVectors
  let rows := joinLines (vecs.map vectorToJson)
  "{\n" ++
  "  \"schema_version\": \"pyca-crypto-codecert-golden-v1\",\n" ++
  "  \"upstream_repo\": \"https://github.com/pyca/cryptography\",\n" ++
  "  \"upstream_tag\": \"51.0.1\",\n" ++
  "  \"upstream_commit\": \"0221b028c126b682abadbc37f56f6ca2a2a453f3\",\n" ++
  s!"  \"total_vectors\": {vecs.length},\n" ++
  s!"  \"expected_ones\": {countOk vecs},\n" ++
  s!"  \"expected_zeros\": {countReject vecs},\n" ++
  "  \"vectors\": [\n" ++
  rows ++ "\n" ++
  "  ]\n" ++
  "}\n"

end PycaCryptoCodeCert.Spec.VectorSchema
