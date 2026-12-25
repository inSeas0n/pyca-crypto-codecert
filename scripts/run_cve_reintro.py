#!/usr/bin/env python3
"""Isolated TempDir CVE-reintroduction verifier for PycaCryptoCodeCert (H01–H06, M01–M02).

Supports:
- `--verify-case <CASE_ID>`: invoked by `rc trust-audit cve-reintro` inside an isolated
  TemporaryDirectory copy where `patches/<CASE_ID>.diff` has already been applied to
  `third_party/cryptography/`. Runs `cargo test --offline --test bug_injection_witnesses`
  with a unique `PYCA_CRYPTO_CODECERT_REBUILD_NONCE` and fail-closed `COMPILE_ERROR_NOT_WITNESS`
  guard (never conflating build failures with caught vulnerabilities).
- Standalone mode (no `--verify-case`): executes clean baseline + all 8 isolated TempDir
  reintroductions and validates `live_repo_unchanged == True`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent

CASE_META: dict[str, dict[str, str]] = {
    "H01": {
        "test_fn": "test_witness_h01",
        "token": "WITNESS_H01_X509_WILDCARD_PERMITTED_ESCAPE",
        "advisory": "CVE-2026-69248",
    },
    "H02": {
        "test_fn": "test_witness_h02",
        "token": "WITNESS_H02_X509_WILDCARD_EXCLUDED_PEER_BYPASS",
        "advisory": "CVE-2026-34073",
    },
    "H03": {
        "test_fn": "test_witness_h03",
        "token": "WITNESS_H03_X509_DUP_INTERMEDIATE_BUDGET_DOS",
        "advisory": "CVE-2026-69249",
    },
    "H04": {
        "test_fn": "test_witness_h04",
        "token": "WITNESS_H04_PKCS7_BLEICHENBACHER_ORACLE",
        "advisory": "CVE-2026-69247",
    },
    "H05": {
        "test_fn": "test_witness_h05",
        "token": "WITNESS_H05_ECC_SECT_SMALL_SUBGROUP",
        "advisory": "CVE-2026-26007",
    },
    "H06": {
        "test_fn": "test_witness_h06",
        "token": "WITNESS_H06_FFI_NONCONTIGUOUS_BUFFER_OOB",
        "advisory": "CVE-2026-39892",
    },
    "M01": {
        "test_fn": "test_witness_m01",
        "token": "WITNESS_M01_RFC5280_EXCLUDED_OVERRIDE_BYPASS",
        "advisory": "MUTANT-M01-RFC5280-EXCL",
    },
    "M02": {
        "test_fn": "test_witness_m02",
        "token": "WITNESS_M02_FFI_PARTIAL_OVERLAP_ALIASING",
        "advisory": "MUTANT-M02-OVERLAP-BUF",
    },
}

WITNESS_SCRUB_RE = re.compile(r"WITNESS_[A-Z0-9_]+")
COMPILE_ERR_RE = re.compile(r"(?:could not compile|error\[E\d+\]|failed to run custom build command)")


def classify_reintro_result(rc: int, combined: str, expected_token: str) -> tuple[str, int, str]:
    """Fail-closed verdict classifier shared by live CVE-reintro and hard-negative self-tests."""
    if COMPILE_ERR_RE.search(combined) or (rc != 0 and "test result: FAILED" not in combined):
        scrubbed = WITNESS_SCRUB_RE.sub("<SCRUBBED_WITNESS>", combined)
        return ("FAIL_COMPILE_ERROR", 2, scrubbed[-2000:])
    if rc == 0:
        return ("FAIL_SILENT_PASS_MIRAGE", 0, "witness unexpectedly exited 0")
    if expected_token not in combined:
        return ("FAIL_MISSING_WITNESS_TOKEN", 2, f"expected {expected_token}")
    return ("PASS_BUG_CAUGHT", rc, f"{expected_token} (rc={rc}, test result: FAILED)")


def _base_env(case_id: str, repo_dir: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["CUDA_VISIBLE_DEVICES"] = "-1"
    env["CARGO_NET_OFFLINE"] = "true"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUTF8"] = "1"
    env["PYCA_CRYPTO_CODECERT_REBUILD_NONCE"] = f"{case_id}:{repo_dir.resolve()}"
    return env


def verify_single_case(repo_dir: Path, case_id: str) -> int:
    if case_id not in CASE_META:
        sys.stderr.write(f"Unknown case_id: {case_id}\n")
        return 2
    meta = CASE_META[case_id]
    harness_dir = repo_dir / "harness"
    env = _base_env(case_id, repo_dir)

    # Force recompilation of target packages even if a shared CARGO_TARGET_DIR is active.
    subprocess.run(
        [
            "cargo",
            "clean",
            "--offline",
            "-p",
            "pyca-crypto-codecert-harness",
            "-p",
            "cryptography-x509-verification",
        ],
        cwd=str(harness_dir),
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )

    proc = subprocess.run(
        [
            "cargo",
            "test",
            "--offline",
            "--locked",
            "--test",
            "bug_injection_witnesses",
            meta["test_fn"],
            "--",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ],
        cwd=str(harness_dir),
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    verdict, out_rc, detail = classify_reintro_result(proc.returncode, combined, meta["token"])
    if verdict == "FAIL_COMPILE_ERROR":
        sys.stderr.write(f"COMPILE_ERROR_NOT_WITNESS ({case_id})\n{detail}\n")
        return out_rc
    if verdict == "FAIL_SILENT_PASS_MIRAGE":
        sys.stdout.write(f"FAIL_SILENT_PASS_MIRAGE ({case_id}): {detail}\n")
        return out_rc
    if verdict == "FAIL_MISSING_WITNESS_TOKEN":
        sys.stderr.write(f"FAIL_MISSING_WITNESS_TOKEN ({case_id}): {detail}\n")
        return out_rc
    sys.stdout.write(f"{detail}\n")
    return out_rc


def _snapshot_tree(root: Path) -> list[tuple[str, int, int]]:
    snap: list[tuple[str, int, int]] = []
    for p in sorted(root.rglob("*")):
        if p.is_file() and ".git" not in p.parts:
            st = p.stat()
            snap.append((p.relative_to(root).as_posix(), st.st_mtime_ns, st.st_size))
    return snap


def run_all_isolated(repo_dir: Path, spec_path: Path) -> dict[str, Any]:
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    up_dir = repo_dir / "third_party" / "cryptography"
    before_snap = _snapshot_tree(up_dir)

    ignore_names = set(spec.get("copy_ignore", []))

    def _ignore_fn(_src: str, names: list[str]) -> set[str]:
        return {n for n in names if n in ignore_names}

    # 1. Clean baseline inside isolated TempDir
    with tempfile.TemporaryDirectory(prefix="pyca_clean_baseline_") as td:
        td_repo = Path(td) / "repo"
        shutil.copytree(repo_dir, td_repo, ignore=_ignore_fn)
        env = _base_env("CLEAN_BASELINE", td_repo)
        base_proc = subprocess.run(
            [
                "cargo",
                "test",
                "--offline",
                "--locked",
                "--test",
                "bug_injection_witnesses",
                "--",
                "--test-threads=1",
            ],
            cwd=str(td_repo / "harness"),
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        clean_baseline_ok = base_proc.returncode == 0

    # 2. Per-case isolated TempDir patch + witness execution
    case_results: list[dict[str, Any]] = []
    passed = 0
    mirages = 0
    compile_errs = 0
    for c in spec["cases"]:
        cid = str(c["case_id"])
        patch_rel = str(c["patch"])
        patch_file = repo_dir / patch_rel
        patch_sha = hashlib.sha256(patch_file.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
        expected_token = str(c["expected_witness_token"])
        with tempfile.TemporaryDirectory(prefix=f"pyca_reintro_{cid}_") as td:
            td_repo = Path(td) / "repo"
            shutil.copytree(repo_dir, td_repo, ignore=_ignore_fn)
            td_up = td_repo / str(c.get("patch_cwd", "third_party/cryptography"))
            ap = subprocess.run(
                ["git", "apply", str((td_repo / patch_rel).resolve())],
                cwd=str(td_up),
                capture_output=True,
                text=True,
                check=False,
            )
            if ap.returncode != 0:
                compile_errs += 1
                case_results.append(
                    {
                        "case_id": cid,
                        "advisory_id": c["advisory_id"],
                        "patch": patch_rel,
                        "patch_sha256": patch_sha,
                        "passed": False,
                        "exit_code": ap.returncode,
                        "matched_tokens": [],
                        "verdict": "FAIL_PATCH_APPLY",
                    }
                )
                continue
            vp = subprocess.run(
                [sys.executable, str(td_repo / "scripts" / "run_cve_reintro.py"), "--verify-case", cid],
                cwd=str(td_repo),
                capture_output=True,
                text=True,
                env=_base_env(cid, td_repo),
                check=False,
            )
            out = (vp.stdout or "") + "\n" + (vp.stderr or "")
            if vp.returncode == 0:
                mirages += 1
                verdict = "FAIL_SILENT_PASS_MIRAGE"
                ok = False
                matched_tokens: list[str] = []
            elif "COMPILE_ERROR_NOT_WITNESS" in out:
                compile_errs += 1
                verdict = "FAIL_COMPILE_ERROR"
                ok = False
                matched_tokens = []
            elif expected_token in out:
                passed += 1
                verdict = "PASS_BUG_CAUGHT"
                ok = True
                matched_tokens = [expected_token]
            else:
                verdict = "FAIL_MISSING_WITNESS_TOKEN"
                ok = False
                matched_tokens = []
            case_results.append(
                {
                    "case_id": cid,
                    "advisory_id": c["advisory_id"],
                    "patch": patch_rel,
                    "patch_sha256": patch_sha,
                    "passed": ok,
                    "exit_code": vp.returncode,
                    "matched_tokens": matched_tokens,
                    "verdict": verdict,
                }
            )

    after_snap = _snapshot_tree(up_dir)
    live_unchanged = before_snap == after_snap
    total = len(spec["cases"])
    overall_ok = clean_baseline_ok and passed == total and mirages == 0 and compile_errs == 0 and live_unchanged
    return {
        "schema_version": "pyca-crypto-codecert-cve-reintro-v1",
        "repo_root": ".",
        "clean_baseline_passed": clean_baseline_ok,
        "total_cases": total,
        "passed_cases": passed,
        "silent_pass_mirages": mirages,
        "compile_errors": compile_errs,
        "live_repo_unchanged": live_unchanged,
        "ok": overall_ok,
        "verdict": "PASS_ALL_BUGS_CAUGHT" if overall_ok else "FAIL_CVE_REINTRO",
        "cases": case_results,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="PycaCryptoCodeCert isolated TempDir CVE-reintro runner")
    ap.add_argument("--repo", default="", help="Repository root (defaults to script parent)")
    ap.add_argument("--verify-case", default="", help="Verify a single already-patched case in cwd")
    ap.add_argument("--spec", default="artifacts/cve_reintro_spec.json", help="Spec JSON path")
    ap.add_argument("--write", default="", help="Optional output receipt JSON path")
    args = ap.parse_args(argv)

    repo = Path(args.repo).resolve() if args.repo else Path.cwd().resolve()
    if args.verify_case:
        return verify_single_case(repo, args.verify_case)

    repo_root = Path(args.repo).resolve() if args.repo else REPO_ROOT
    spec_path = Path(args.spec) if Path(args.spec).is_absolute() else (repo_root / args.spec)
    res = run_all_isolated(repo_root, spec_path)
    text = json.dumps(res, indent=2) + "\n"
    if args.write:
        out = Path(args.write) if Path(args.write).is_absolute() else (repo_root / args.write)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8", newline="\n")
    sys.stdout.write(text)
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
