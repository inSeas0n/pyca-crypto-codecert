/-
  EmitGoldenVectors — Deterministic LF JSON emitter for PycaCryptoCodeCert (176 vectors).
  Supports `--stdout` and `--out <path>` with single trailing LF (`IO.print`, never `IO.println`).
-/
import PycaCryptoCodeCert.Spec.VectorSchema

open PycaCryptoCodeCert.Spec.VectorSchema

def main (args : List String) : IO Unit := do
  let payload := emitGoldenVectorsJson
  match args with
  | ["--stdout"] =>
      IO.print payload
  | ["--out", outPath] =>
      IO.FS.writeFile outPath payload
  | [] =>
      IO.print payload
  | _ =>
      throw (IO.userError "Usage: emit_golden_vectors [--stdout | --out <path>]")
