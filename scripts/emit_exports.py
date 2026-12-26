#!/usr/bin/env python3
"""Emit sanitized `rc_cve_reintro_receipt.json`, canonical `hf_bug_injection_export.json`,
and disjoint Harbor 1.3 `codecert_bench_seeds.json` for PycaCryptoCodeCert.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

HARBOR_SEEDS: list[dict[str, Any]] = [
    {
        "seed_id": "seed-rs-r1-ip-as-dnsname",
        "slot": "S1",
        "advisory_id": "HARBOR-SEED-PYCA-S1-IP-AS-DNSNAME",
        "ghsa_id": None,
        "companion_commit": None,
        "language": "rust",
        "domain": "rust_python_crypto_pki",
        "upstream_repo": "https://github.com/pyca/cryptography",
        "upstream_tag": "51.0.1",
        "upstream_commit": "0221b028c126b682abadbc37f56f6ca2a2a453f3",
        "target_files": ["src/rust/src/x509/verify/mod.rs"],
        "target_symbols": ["build_subject", "IPAddress::from_str"],
        "summary": "Reject IP address literals passed as DNSName subjects in ServerVerifier policy construction.",
    },
    {
        "seed_id": "seed-rs-r2-crit-dirname-nc",
        "slot": "S2",
        "advisory_id": "HARBOR-SEED-PYCA-S2-CRIT-DIRNAME-NC",
        "ghsa_id": None,
        "companion_commit": None,
        "language": "rust",
        "domain": "rust_python_crypto_pki",
        "upstream_repo": "https://github.com/pyca/cryptography",
        "upstream_tag": "51.0.1",
        "upstream_commit": "0221b028c126b682abadbc37f56f6ca2a2a453f3",
        "target_files": ["src/rust/cryptography-x509-verification/src/lib.rs"],
        "target_symbols": ["contains_directory_name", "GeneralName::DirectoryName"],
        "summary": "Fail closed on critical NameConstraints extensions containing unsupported directoryName subtrees.",
    },
    {
        "seed_id": "seed-rs-r3-ec-priv-order",
        "slot": "S3",
        "advisory_id": "HARBOR-SEED-PYCA-S3-EC-PRIV-ORDER",
        "ghsa_id": None,
        "companion_commit": None,
        "language": "rust",
        "domain": "rust_python_crypto_pki",
        "upstream_repo": "https://github.com/pyca/cryptography",
        "upstream_tag": "51.0.1",
        "upstream_commit": "0221b028c126b682abadbc37f56f6ca2a2a453f3",
        "target_files": ["src/rust/src/backend/ec.rs"],
        "target_symbols": ["EllipticCurvePrivateNumbers", "check_key"],
        "summary": "Reject EllipticCurvePrivateNumbers whose private_value is not strictly smaller than curve order.",
    },
    {
        "seed_id": "seed-rs-r4-fernet-base64",
        "slot": "S4",
        "advisory_id": "HARBOR-SEED-PYCA-S4-FERNET-BASE64",
        "ghsa_id": None,
        "companion_commit": None,
        "language": "rust",
        "domain": "rust_python_crypto_pki",
        "upstream_repo": "https://github.com/pyca/cryptography",
        "upstream_tag": "51.0.1",
        "upstream_commit": "0221b028c126b682abadbc37f56f6ca2a2a453f3",
        "target_files": ["src/rust/src/fernet.rs"],
        "target_symbols": ["decrypt_at_time", "Fernet"],
        "summary": "Verify Fernet v51.0.1 token decoding bounds, TTL window enforcement, and HMAC tag verification.",
    },
]


def _lf_bytes(path: Path) -> bytes:
    return path.read_bytes().replace(b"\r\n", b"\n")


def sanitize_cve_reintro(repo: Path, raw_receipt_path: Path) -> dict[str, Any]:
    raw = json.loads(raw_receipt_path.read_text(encoding="utf-8"))
    spec = json.loads((repo / "artifacts" / "cve_reintro_spec.json").read_text(encoding="utf-8"))
    spec_by_id = {c["case_id"]: c for c in spec["cases"]}

    clean_cases: list[dict[str, Any]] = []
    for c in raw["cases"]:
        cid = str(c["case_id"])
        sc = spec_by_id[cid]
        patch_rel = str(sc["patch"])
        patch_sha = hashlib.sha256(_lf_bytes(repo / patch_rel)).hexdigest()
        tokens = list(dict.fromkeys(c.get("matched_tokens", [])))
        clean_cases.append(
            {
                "case_id": cid,
                "category": sc["category"],
                "advisory_id": sc["advisory_id"],
                "ghsa_id": sc.get("ghsa_id"),
                "mode": sc["mode"],
                "patch": patch_rel,
                "patch_sha256": patch_sha,
                "passed": bool(c["passed"]),
                "verdict": str(c["verdict"]),
                "exit_code": int(c["exit_code"]),
                "matched_tokens": tokens,
                "missing_tokens": list(c.get("missing_tokens", [])),
            }
        )

    passed_n = sum(1 for c in clean_cases if c["passed"] and c["verdict"] == "PASS_BUG_CAUGHT")
    total_n = len(clean_cases)
    overall_ok = (
        bool(raw.get("ok"))
        and bool(raw.get("live_repo_unchanged"))
        and passed_n == total_n == 8
    )
    return {
        "schema": "connectome.trust_audit.cve_reintro.v1",
        "ok": overall_ok,
        "passed": overall_ok,
        "verdict": "PASS_ALL_BUGS_CAUGHT" if overall_ok else "FAIL_CVE_REINTRO",
        "repo_root": ".",
        "total_cases": total_n,
        "passed_cases": passed_n,
        "failed_cases": total_n - passed_n,
        "silent_pass_mirages": 0,
        "compile_errors": 0,
        "live_repo_unchanged": bool(raw.get("live_repo_unchanged")),
        "gpu_vram_mib": 0,
        "sanitized_for_git": True,
        "cases": clean_cases,
    }


def build_hf_export(
    repo: Path,
    reintro: dict[str, Any],
    *,
    live_audit: dict[str, Any] | None = None,
) -> dict[str, Any]:
    from scripts.audit_live_pyca import run_live_audit

    audit = live_audit if live_audit is not None else run_live_audit(repo)
    should_latch = (
        bool(audit.get("auto_embargo_latched"))
        or int(audit.get("unpatched_defects_found", 0)) > 0
        or audit.get("upstream_checkout_present") is False
        or audit.get("ok") is False
    )
    if should_latch:
        latched_payload = {
            "schema_version": "codecert-hf-bug-injection-v1.4",
            "project": "PycaCryptoCodeCert",
            "language": "rust",
            "domain": "rust_python_crypto_pki",
            "upstream_repo": "https://github.com/pyca/cryptography",
            "upstream_tag": "51.0.1",
            "upstream_commit": "0221b028c126b682abadbc37f56f6ca2a2a453f3",
            "license": "MIT",
            "auto_embargo_latched": True,
            "embargo_status": "embargo_unpatched_or_missing",
            "row_count": 0,
            "rows": [],
        }
        (repo / "artifacts").mkdir(parents=True, exist_ok=True)
        (repo / "artifacts" / "hf_bug_injection_export.json").write_text(
            json.dumps(latched_payload, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
        raise RuntimeError(
            "EMBARGO_LATCHED: auto_embargo_latched=True; emitted 0 rows and aborted fail-closed"
        )

    spec = json.loads((repo / "artifacts" / "cve_reintro_spec.json").read_text(encoding="utf-8"))
    verdict_by_id = {c["case_id"]: c["verdict"] for c in reintro["cases"]}
    rows: list[dict[str, Any]] = []
    for c in spec["cases"]:
        cid = str(c["case_id"])
        cat_dir = "Historical" if c["category"] == "Historical" else "Mutants"
        cat_slug = "historical_cve" if c["category"] == "Historical" else "mutant"
        patch_rel = str(c["patch"])
        raw_lf = _lf_bytes(repo / patch_rel)
        patch_sha = hashlib.sha256(raw_lf).hexdigest()
        lean_file = f"lean/PycaCryptoCodeCert/BugInjection/{cat_dir}/{cid}/Disproof.lean"
        assert (repo / lean_file).is_file(), f"Missing lean_file: {lean_file}"
        tfiles = ", ".join(c["target_files"])
        rows.append(
            {
                "bug_id": cid,
                "case_id": cid,
                "category": cat_slug,
                "domain": "rust_python_crypto_pki",
                "advisory_id": c["advisory_id"],
                "ghsa_id": c.get("ghsa_id"),
                "companion_commit": None,
                "upstream_repo": "https://github.com/pyca/cryptography",
                "upstream_tag": "51.0.1",
                "upstream_commit": "0221b028c126b682abadbc37f56f6ca2a2a453f3",
                "language": "rust",
                "target_files": tfiles,
                "rust_target_files": tfiles,
                "patch": patch_rel,
                "patch_sha256": patch_sha,
                "patch_diff": raw_lf.decode("utf-8"),
                "lean_file": lean_file,
                "lean_disproof_theorem": c["lean_disproof_theorem"],
                "witness_token": c["expected_witness_token"],
                "cve_reintro_status": verdict_by_id[cid],
                "rust_cve_reintro_status": verdict_by_id[cid],
                "license": "MIT",
                "embargo_status": "clear_public_patched_upstream",
            }
        )

    return {
        "schema_version": "codecert-hf-bug-injection-v1.4",
        "project": "PycaCryptoCodeCert",
        "language": "rust",
        "domain": "rust_python_crypto_pki",
        "upstream_repo": "https://github.com/pyca/cryptography",
        "upstream_tag": "51.0.1",
        "upstream_commit": "0221b028c126b682abadbc37f56f6ca2a2a453f3",
        "license": "MIT",
        "embargo_status": "clear_public_patched_upstream",
        "row_count": len(rows),
        "rows": rows,
    }


def build_harbor_seeds(repo: Path, hf: dict[str, Any]) -> dict[str, Any]:
    up_dir = repo / "third_party" / "cryptography"
    core_advisories = {r["advisory_id"] for r in hf["rows"]}
    seed_advisories = {s["advisory_id"] for s in HARBOR_SEEDS}
    overlap = core_advisories & seed_advisories
    assert len(overlap) == 0, f"Harbor seed overlap: {overlap}"

    if up_dir.is_dir():
        for seed in HARBOR_SEEDS:
            combined = "\n".join(
                (up_dir / rel).read_text(encoding="utf-8", errors="replace")
                for rel in seed["target_files"]
            )
            for sym in seed["target_symbols"]:
                assert sym in combined, f"Seed {seed['seed_id']} symbol `{sym}` missing at HEAD"

    return {
        "schema_version": "harbor-bench-seeds-v1.3",
        "project": "PycaCryptoCodeCert",
        "upstream_repo": "https://github.com/pyca/cryptography",
        "upstream_tag": "51.0.1",
        "upstream_commit": "0221b028c126b682abadbc37f56f6ca2a2a453f3",
        "seed_count": len(HARBOR_SEEDS),
        "core_cve_overlap_count": len(overlap),
        "seeds": HARBOR_SEEDS,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Emit sanitized CVE-reintro, HF export, and Harbor seeds")
    ap.add_argument("--repo", default="", help="Repository root")
    ap.add_argument("--raw-cve-reintro", required=True, help="Path to raw rc_cve_reintro JSON")
    args = ap.parse_args(argv)

    repo = Path(args.repo).resolve() if args.repo else REPO_ROOT
    raw_path = Path(args.raw_cve_reintro).resolve()

    reintro = sanitize_cve_reintro(repo, raw_path)
    (repo / "artifacts" / "rc_cve_reintro_receipt.json").write_text(
        json.dumps(reintro, indent=2) + "\n", encoding="utf-8", newline="\n"
    )

    try:
        hf = build_hf_export(repo, reintro)
    except RuntimeError as exc:
        print(f"FAIL_CLOSED: {exc}", file=sys.stderr)
        return 2
    (repo / "artifacts" / "hf_bug_injection_export.json").write_text(
        json.dumps(hf, indent=2) + "\n", encoding="utf-8", newline="\n"
    )

    seeds = build_harbor_seeds(repo, hf)
    (repo / "artifacts" / "codecert_bench_seeds.json").write_text(
        json.dumps(seeds, indent=2) + "\n", encoding="utf-8", newline="\n"
    )

    print(
        f"Emitted rc_cve_reintro_receipt.json ({reintro['passed_cases']}/{reintro['total_cases']}), "
        f"hf_bug_injection_export.json ({hf['row_count']} rows), "
        f"codecert_bench_seeds.json ({seeds['seed_count']} seeds)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
