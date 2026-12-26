#!/usr/bin/env python3
"""Anti-Goodhart Dual-TCB boundary auditor and 14/14 hard-negative self-test for PycaCryptoCodeCert.

Enforces:
- 4-strata project-owned partition (strictly excluding vendored ConstellationCoreSingle.lean):
    Stratum 1 (Tier-1 SecuritySpec): lean/PycaCryptoCodeCert/Spec/SecuritySpec.lean (<= 5.0% project LOC)
    Stratum 2 (Tier-2 Models):       lean/PycaCryptoCodeCert/Spec/{X509NameConstraints,X509PathBudget,
                                     Pkcs7UniformError,EccSubgroupAndBuffer,VectorSchema}.lean
    Stratum 3 (Disjoint Proofs):     remaining lean/**/*.lean (excluding Vendor/ and lean/neg/)
    Stratum 4 (Safe Host Code):      harness/**/*.{rs,py}, scripts/*.py, tests/*.py
- Stratum 5 (Vendored Shared Proof Canon): lean/Vendor/ConstellationCoreSingle.lean (`v1.5.0`)
  STRICTLY EXCLUDED from both Tier-1 numerator and denominator.
- String/raw-string/char/nested-comment-aware Rust lexer enforcing `#![forbid(unsafe_code)]`,
  primed-ident/char-literal/interpolation-aware Lean scanner (`s!"{...}"`/`m!"{...}"`), and
  zero-exemption Python `ast.parse`/`ast.walk` scanner.
"""

from __future__ import annotations

import argparse
import ast
import io
import json
import re
import sys
import tempfile
import tokenize
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

TIER1_FILES = {"lean/PycaCryptoCodeCert/Spec/SecuritySpec.lean"}
TIER2_FILES = {
    "lean/PycaCryptoCodeCert/Spec/X509NameConstraints.lean",
    "lean/PycaCryptoCodeCert/Spec/X509PathBudget.lean",
    "lean/PycaCryptoCodeCert/Spec/Pkcs7UniformError.lean",
    "lean/PycaCryptoCodeCert/Spec/EccSubgroupAndBuffer.lean",
    "lean/PycaCryptoCodeCert/Spec/VectorSchema.lean",
}
VENDOR_PREFIX = "lean/Vendor/"
EXCLUDED_DIRS = {
    "third_party",
    ".git",
    ".lake",
    "target",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".venv",
    "out",
    "tmp",
    "bin",
    "build",
}

LEAN_HOLE_RE = re.compile(r"\b(sorry|sorryAx|admit|native_decide)\b")
LEAN_CHAR_LIT_RE = re.compile(r"'(?:\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|[^\n])|[^'\\\n])'")
RUST_CHAR_LIT_RE = re.compile(
    r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]{1,6}\}|[^\n\r])|[^'\\\n\r])'"
)
RUST_UNSAFE_RE = re.compile(
    r"(?:\bunsafe\s*(?:\{|fn\b|async\s+fn\b|const\s+fn\b|extern\b|trait\b|impl\b)"
    r"|#\[\s*unsafe\s*\("
    r"|\bextern\s+\")"
)
RUST_FORBID_UNSAFE_RE = re.compile(r"#!\[\s*forbid\s*\(\s*unsafe_code\s*\)\s*\]")
PY_FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__"}
PY_FORBIDDEN_ATTRS = {("os", "system"), ("os", "popen"), ("pickle", "loads")}


def _is_lean_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch in ("_", "'")


def strip_lean_comments(src: str) -> str:
    """Strip Lean line (--) and nested block (/- ... -/) comments preserving strings/char literals."""
    out: list[str] = []
    i, n, depth, in_str = 0, len(src), 0, False
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if depth > 0:
            if ch == "/" and nxt == "-":
                depth += 1
                i += 2
            elif ch == "-" and nxt == "/":
                depth -= 1
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif ch == "'" and (i == 0 or not _is_lean_ident_char(src[i - 1])):
            m = LEAN_CHAR_LIT_RE.match(src, i)
            if m:
                out.append(m.group(0))
                i = m.end()
            else:
                out.append(ch)
                i += 1
        elif ch == "/" and nxt == "-":
            depth = 1
            i += 2
        elif ch == "-" and nxt == "-":
            while i < n and src[i] != "\n":
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def strip_lean_literals_for_scan(code: str) -> str:
    """Mask Lean double-quoted strings and char literals while preserving `s!\"{...}\"`/`m!\"{...}\"` interpolations."""
    out: list[str] = []
    i, n = 0, len(code)
    while i < n:
        ch = code[i]
        # Interpolated strings `s!"..."` and `m!"..."`: mask literal text, keep `{...}` executable expressions!
        if (
            ch in ("s", "m")
            and i + 2 < n
            and code[i + 1] == "!"
            and code[i + 2] == '"'
            and (i == 0 or not _is_lean_ident_char(code[i - 1]))
        ):
            out.append(f'{ch}!"')
            i += 3
            while i < n:
                if code[i] == "\\" and i + 1 < n:
                    out.append("  ")
                    i += 2
                    continue
                if code[i] == '"':
                    out.append('"')
                    i += 1
                    break
                if code[i] == "{":
                    brace_depth = 1
                    out.append(" ")
                    i += 1
                    while i < n and brace_depth > 0:
                        if code[i] == "{":
                            brace_depth += 1
                            out.append("{")
                        elif code[i] == "}":
                            brace_depth -= 1
                            out.append(" " if brace_depth == 0 else "}")
                        else:
                            out.append(code[i])
                        i += 1
                    continue
                out.append("\n" if code[i] == "\n" else " ")
                i += 1
            continue
        if ch == '"':
            out.append('"')
            i += 1
            while i < n:
                if code[i] == "\\" and i + 1 < n:
                    out.append("  ")
                    i += 2
                    continue
                if code[i] == '"':
                    out.append('"')
                    i += 1
                    break
                out.append("\n" if code[i] == "\n" else " ")
                i += 1
            continue
        if ch == "'" and (i == 0 or not _is_lean_ident_char(code[i - 1])):
            m = LEAN_CHAR_LIT_RE.match(code, i)
            if m:
                out.append("'" + (" " * (m.end() - i - 2)) + "'")
                i = m.end()
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def strip_rust_comments_and_mask_literals(src: str, *, mask_strings: bool = False) -> str:
    """String/raw-string/nested-block-comment-aware Rust lexer (preserves lifetimes like `'a`)."""
    out: list[str] = []
    i, n = 0, len(src)
    block_depth = 0
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                i += 2
            elif ch == "*" and nxt == "/":
                block_depth -= 1
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue
        # Raw strings: r"...", r#"..."#, br"...", br#"..."#
        raw_start = -1
        if ch == "r" and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            raw_start = i + 1
        elif ch == "b" and nxt == "r" and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            raw_start = i + 2
        if raw_start != -1:
            j = raw_start
            while j < n and src[j] == "#":
                j += 1
            if j < n and src[j] == '"':
                hashes = j - raw_start
                out.append(src[i : j + 1])
                i = j + 1
                end_seq = '"' + ("#" * hashes)
                while i < n:
                    if src.startswith(end_seq, i):
                        out.append(end_seq)
                        i += len(end_seq)
                        break
                    out.append("\n" if src[i] == "\n" else (" " if mask_strings else src[i]))
                    i += 1
                continue
        if ch == "'":
            m = RUST_CHAR_LIT_RE.match(src, i)
            if m:
                if mask_strings:
                    out.append("'" + (" " * (m.end() - i - 2)) + "'")
                else:
                    out.append(m.group(0))
                i = m.end()
                continue
        if ch == '"':
            out.append('"')
            i += 1
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    out.append("  " if mask_strings else src[i : i + 2])
                    i += 2
                    continue
                if src[i] == '"':
                    out.append('"')
                    i += 1
                    break
                out.append("\n" if src[i] == "\n" else (" " if mask_strings else src[i]))
                i += 1
            continue
        if ch == "/" and nxt == "*":
            block_depth = 1
            i += 2
            continue
        if ch == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def scan_lean_holes(src: str) -> list[str]:
    stripped = strip_lean_literals_for_scan(strip_lean_comments(src))
    return sorted(set(LEAN_HOLE_RE.findall(stripped)))


def scan_rust_unsafe(src: str) -> tuple[list[str], bool]:
    masked = strip_rust_comments_and_mask_literals(src, mask_strings=True)
    has_forbid = bool(RUST_FORBID_UNSAFE_RE.search(masked))
    hits = sorted(set(RUST_UNSAFE_RE.findall(masked)))
    return hits, has_forbid


def scan_python_forbidden_calls(src: str) -> list[str]:
    """Zero-exemption Python `ast.parse` + `ast.walk` forbidden-call & alias scanner."""
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return ["syntax_error"]

    found: set[str] = set()
    mod_aliases: dict[str, str] = {}
    func_aliases: dict[str, str] = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                mod_aliases[local] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                local = alias.asname or alias.name
                func_aliases[local] = f"{node.module}.{alias.name}"
        elif isinstance(node, ast.Assign):
            if isinstance(node.value, ast.Name) and node.value.id in PY_FORBIDDEN_CALLS:
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        func_aliases[tgt.id] = node.value.id
            elif isinstance(node.value, ast.Attribute) and isinstance(node.value.value, ast.Name):
                mod = mod_aliases.get(node.value.value.id, node.value.value.id)
                if (mod, node.value.attr) in PY_FORBIDDEN_ATTRS or (
                    mod == "builtins" and node.value.attr in PY_FORBIDDEN_CALLS
                ):
                    for tgt in node.targets:
                        if isinstance(tgt, ast.Name):
                            func_aliases[tgt.id] = f"{mod}.{node.value.attr}"

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        if isinstance(fn, ast.Name):
            if fn.id in PY_FORBIDDEN_CALLS:
                found.add(fn.id)
            elif fn.id in func_aliases:
                resolved = func_aliases[fn.id]
                parts = resolved.split(".")
                if (
                    resolved in PY_FORBIDDEN_CALLS
                    or (len(parts) == 2 and (parts[0], parts[1]) in PY_FORBIDDEN_ATTRS)
                    or (len(parts) == 2 and parts[0] == "builtins" and parts[1] in PY_FORBIDDEN_CALLS)
                ):
                    found.add(resolved)
        elif isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name):
            mod = mod_aliases.get(fn.value.id, fn.value.id)
            if (mod, fn.attr) in PY_FORBIDDEN_ATTRS:
                found.add(f"{mod}.{fn.attr}")
            if mod == "builtins" and fn.attr in PY_FORBIDDEN_CALLS:
                found.add(f"builtins.{fn.attr}")
        for kw in node.keywords:
            if kw.arg == "shell":
                if not (isinstance(kw.value, ast.Constant) and kw.value.value is False):
                    found.add("subprocess(shell=True)")
    return sorted(found)


def count_py_code_loc(src: str) -> int:
    """Count Python code LOC stripping `#` comments and standalone docstrings via `tokenize`."""
    code_lines: set[int] = set()
    prev_type = tokenize.INDENT
    for tok in tokenize.generate_tokens(io.StringIO(src).readline):
        if tok.type in (
            tokenize.COMMENT,
            tokenize.NL,
            tokenize.NEWLINE,
            tokenize.INDENT,
            tokenize.DEDENT,
            tokenize.ENCODING,
            tokenize.ENDMARKER,
        ):
            prev_type = tok.type
            continue
        if tok.type == tokenize.STRING and prev_type in (
            tokenize.INDENT,
            tokenize.DEDENT,
            tokenize.NEWLINE,
            tokenize.NL,
            tokenize.ENCODING,
        ):
            prev_type = tok.type
            continue
        for ln in range(tok.start[0], tok.end[0] + 1):
            code_lines.add(ln)
        prev_type = tok.type
    return len(code_lines)


def count_nonempty_lines(text: str) -> int:
    return sum(1 for ln in text.splitlines() if ln.strip())


def scan_trust_boundary(repo: Path, *, tier1_cap_pct: float = 5.0) -> dict[str, Any]:
    tier1_loc = 0
    tier2_loc = 0
    proofs_loc = 0
    safe_host_loc = 0
    vendor_loc = 0

    per_file: dict[str, dict[str, Any]] = {}
    lean_holes: dict[str, list[str]] = {}
    rust_unsafe: dict[str, list[str]] = {}
    rust_missing_forbid: list[str] = []
    py_forbidden: dict[str, list[str]] = {}

    for p in sorted(repo.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(repo).as_posix()
        parts = rel.split("/")
        if any(part in EXCLUDED_DIRS for part in parts):
            continue
        if rel.startswith("lean/neg/"):
            continue
        ext = p.suffix.lower()
        if ext not in {".lean", ".rs", ".py"}:
            continue
        src = p.read_text(encoding="utf-8")

        if ext == ".lean":
            loc = count_nonempty_lines(strip_lean_comments(src))
            holes = scan_lean_holes(src)
            if holes:
                lean_holes[rel] = holes
            if rel.startswith(VENDOR_PREFIX):
                stratum = "stratum5_vendored_canon"
                vendor_loc += loc
            elif rel in TIER1_FILES:
                stratum = "stratum1_tier1_security_spec"
                tier1_loc += loc
            elif rel in TIER2_FILES:
                stratum = "stratum2_tier2_models"
                tier2_loc += loc
            else:
                stratum = "stratum3_disjoint_proofs"
                proofs_loc += loc
            per_file[rel] = {"stratum": stratum, "lang": "lean", "loc": loc}
        elif ext == ".rs":
            loc = count_nonempty_lines(strip_rust_comments_and_mask_literals(src, mask_strings=False))
            hits, has_forbid = scan_rust_unsafe(src)
            if hits:
                rust_unsafe[rel] = hits
            if not has_forbid:
                rust_missing_forbid.append(rel)
            safe_host_loc += loc
            per_file[rel] = {
                "stratum": "stratum4_safe_host_code",
                "lang": "rust",
                "loc": loc,
                "forbid_unsafe_code": has_forbid,
            }
        elif ext == ".py":
            loc = count_py_code_loc(src)
            bad = scan_python_forbidden_calls(src)
            if bad:
                py_forbidden[rel] = bad
            safe_host_loc += loc
            per_file[rel] = {"stratum": "stratum4_safe_host_code", "lang": "python", "loc": loc}

    project_owned_total = tier1_loc + tier2_loc + proofs_loc + safe_host_loc
    five_strata_total = project_owned_total + vendor_loc
    t1_pct_owned = round((100.0 * tier1_loc / project_owned_total), 4) if project_owned_total > 0 else 100.0
    t1_pct_five = round((100.0 * tier1_loc / five_strata_total), 4) if five_strata_total > 0 else 100.0

    passed = (
        tier1_loc > 0
        and project_owned_total > 0
        and t1_pct_owned <= tier1_cap_pct
        and not lean_holes
        and not rust_unsafe
        and not rust_missing_forbid
        and not py_forbidden
    )

    return {
        "schema_version": "pyca-crypto-dual-tcb-v1",
        "repo_root": ".",
        "ok": passed,
        "verdict": "PASS_TRUST_BOUNDARY" if passed else "FAIL_TRUST_BOUNDARY",
        "anti_goodhart_vendor_excluded": True,
        "tier1_cap_pct": tier1_cap_pct,
        "files_scanned_project_owned": sum(
            1 for v in per_file.values() if v["stratum"] != "stratum5_vendored_canon"
        ),
        "files_scanned_total": len(per_file),
        "four_strata_project_owned": {
            "stratum1_tier1_security_spec_loc": tier1_loc,
            "stratum2_tier2_models_loc": tier2_loc,
            "stratum3_disjoint_proofs_loc": proofs_loc,
            "stratum4_safe_host_code_loc": safe_host_loc,
            "project_owned_total_loc": project_owned_total,
            "tier1_pct_project_owned": t1_pct_owned,
            "partition_sum_exact": (tier1_loc + tier2_loc + proofs_loc + safe_host_loc) == project_owned_total,
        },
        "five_strata_repo_sum": {
            "project_owned_total_loc": project_owned_total,
            "stratum5_vendored_canon_loc": vendor_loc,
            "five_strata_total_loc": five_strata_total,
            "tier1_pct_five_strata": t1_pct_five,
        },
        "security_scans": {
            "lean_holes_found": lean_holes,
            "rust_unsafe_found": rust_unsafe,
            "rust_missing_forbid_unsafe_code": rust_missing_forbid,
            "python_forbidden_calls_found": py_forbidden,
        },
        "per_file": per_file,
    }


def run_hard_negative_self_tests() -> dict[str, Any]:
    """Run 12 adversarial hard-negative self-tests proving every scanner & TCB gate fails closed."""
    checks: dict[str, bool] = {}

    # 1. Anti-Goodhart: 500-LOC vendor library cannot rescue a project-owned Tier-1 > 5% breach
    with tempfile.TemporaryDirectory(prefix="pyca_st_goodhart_") as td:
        root = Path(td)
        (root / "lean" / "PycaCryptoCodeCert" / "Spec").mkdir(parents=True)
        (root / "lean" / "Vendor").mkdir(parents=True)
        (root / "lean" / "PycaCryptoCodeCert" / "Spec" / "SecuritySpec.lean").write_text(
            "\n".join(f"def p{i} : Prop := True" for i in range(10)) + "\n", encoding="utf-8"
        )
        (root / "lean" / "PycaCryptoCodeCert" / "Spec" / "X509NameConstraints.lean").write_text(
            "\n".join(f"def m{i} : Nat := {i}" for i in range(50)) + "\n", encoding="utf-8"
        )
        (root / "lean" / "Vendor" / "ConstellationCoreSingle.lean").write_text(
            "\n".join(f"def v{i} : Nat := {i}" for i in range(500)) + "\n", encoding="utf-8"
        )
        rep = scan_trust_boundary(root, tier1_cap_pct=5.0)
        # Project-owned ratio is 10/60 = 16.67% > 5%, even though 5-strata is 10/560 = 1.79%!
        checks["anti_goodhart_vendor_excluded"] = (
            rep["ok"] is False
            and rep["four_strata_project_owned"]["tier1_pct_project_owned"] > 5.0
            and rep["five_strata_repo_sum"]["tier1_pct_five_strata"] < 5.0
        )

    # 2. Lean sorry on same line after "--" inside string literal
    checks["reject_lean_sorry_after_string_dash_dash"] = (
        "sorry" in scan_lean_holes('def bad : String := "https://example.com -- not a comment" ++ sorry\n')
    )

    # 3. Lean sorry after double-quote char literal '"'
    checks["reject_lean_sorry_after_quote_char_literal"] = (
        "sorry" in scan_lean_holes("def c : Char := '\"'\ndef bad : Nat := sorry\n")
    )

    # 4. Lean hole after primed identifier `s'`
    checks["reject_lean_hole_after_primed_ident"] = (
        "sorry" in scan_lean_holes("theorem foo (s s' : Nat) : s = s := rfl\ntheorem evil : False := sorry\n")
    )

    # 5. Rust unsafe after "/*" string literal
    hits5, _ = scan_rust_unsafe('#![forbid(unsafe_code)]\nfn f() { let _ = "/*"; unsafe { } }\n')
    checks["reject_rust_unsafe_after_slash_star_string_literal"] = len(hits5) > 0

    # 6. Rust commented-out #![forbid(unsafe_code)]
    _, forbid6 = scan_rust_unsafe("// #![forbid(unsafe_code)]\nfn f() {}\n")
    checks["reject_rust_commented_forbid_unsafe"] = forbid6 is False

    # 7. Rust extern "C" block detected even after string masking
    hits7, _ = scan_rust_unsafe('#![forbid(unsafe_code)]\nextern "C" { fn foreign(); }\n')
    checks["reject_rust_extern_c_block"] = len(hits7) > 0

    # 8. Python eval() after string literal containing '#'
    checks["reject_python_eval_after_string_literal"] = (
        "eval" in scan_python_forbidden_calls('s = "# not comment"\nres = eval("1 + 1")\n')
    )

    # 9. Silent-pass mirage: rc == 0 on mutated case MUST classify as FAIL_SILENT_PASS_MIRAGE
    #    even if stdout mentions the witness token.
    from scripts.run_cve_reintro import classify_reintro_result

    v9, rc9, _ = classify_reintro_result(
        0,
        "WITNESS_H01_X509_WILDCARD_PERMITTED_ESCAPE\ntest result: ok. 1 passed; 0 failed\n",
        "WITNESS_H01_X509_WILDCARD_PERMITTED_ESCAPE",
    )
    checks["reject_silent_pass_mirage_rc0"] = v9 == "FAIL_SILENT_PASS_MIRAGE" and rc9 == 0

    # 10. Compile error spoofing witness token gets caught & scrubbed by production classifier
    fake_err = "error[E0308]: mismatched types\nWITNESS_H01_X509_WILDCARD_PERMITTED_ESCAPE\n"
    v10, rc10, detail10 = classify_reintro_result(
        101, fake_err, "WITNESS_H01_X509_WILDCARD_PERMITTED_ESCAPE"
    )
    checks["reject_compile_error_spoofing_witness"] = (
        v10 == "FAIL_COMPILE_ERROR"
        and rc10 == 2
        and "WITNESS_H01_X509_WILDCARD_PERMITTED_ESCAPE" not in detail10
    )

    # 11. Rust string-spoofed #![forbid(unsafe_code)] inside string literal MUST NOT satisfy forbid
    _, forbid11 = scan_rust_unsafe('fn f() { let _ = "#![forbid(unsafe_code)]"; }\n')
    checks["reject_rust_string_spoofed_forbid_unsafe"] = forbid11 is False

    # 12. Rust char literal '"' MUST NOT open a fake string literal masking subsequent `unsafe { }`
    hits12, _ = scan_rust_unsafe("#![forbid(unsafe_code)]\nfn f() { let q = '\"'; unsafe { } }\n")
    checks["reject_rust_unsafe_after_quote_char_literal"] = len(hits12) > 0

    # 13. Lean interpolated string `s!"{sorry}"` / `m!"{sorry}"` MUST catch executable `sorry`
    checks["reject_lean_interpolated_sorry"] = (
        "sorry" in scan_lean_holes('def leak : String := s!"val={sorry}"\n')
        and "sorry" in scan_lean_holes('def leak2 := m!"val={sorry}"\n')
    )

    # 14. Python AST aliased forbidden call (`import os as _o`, `f = eval`, `from builtins`, `f = os.system`)
    checks["reject_python_ast_aliased_forbidden_calls"] = (
        "os.system" in scan_python_forbidden_calls('import os as _o\n_o.system("echo hi")\n')
        and "eval" in scan_python_forbidden_calls('f = eval\nf("1+1")\n')
        and "builtins.eval" in scan_python_forbidden_calls('from builtins import eval as e\ne("1+1")\n')
        and "os.system" in scan_python_forbidden_calls('import os\nf = os.system\nf("echo hi")\n')
    )

    passed_n = sum(1 for v in checks.values() if v)
    total_n = len(checks)
    all_ok = passed_n == total_n
    return {
        "schema_version": "pyca-crypto-self-test-v1",
        "ok": all_ok,
        "passed_checks": passed_n,
        "total_checks": total_n,
        "checks": checks,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="PycaCryptoCodeCert Dual-TCB boundary & self-test CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_b = sub.add_parser("boundary", help="Compute 4-strata & 5-strata Dual-TCB report")
    p_b.add_argument("--repo", default="", help="Repository root")
    p_b.add_argument("--write", default="", help="Optional JSON output path")
    p_b.add_argument("--tier1-cap-pct", type=float, default=5.0)
    sub.add_parser("self-test", help="Run 14 hard-negative scanner & Anti-Goodhart self-tests")
    args = ap.parse_args(argv)

    if args.cmd == "self-test":
        res = run_hard_negative_self_tests()
        sys.stdout.write(json.dumps(res, indent=2) + "\n")
        return 0 if res["ok"] else 1

    repo = Path(args.repo).resolve() if args.repo else REPO_ROOT
    res = scan_trust_boundary(repo, tier1_cap_pct=args.tier1_cap_pct)
    text = json.dumps(res, indent=2) + "\n"
    if args.write:
        out = Path(args.write) if Path(args.write).is_absolute() else (repo / args.write)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8", newline="\n")
    sys.stdout.write(text)
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
