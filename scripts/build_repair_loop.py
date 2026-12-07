#!/usr/bin/env python3
"""Iterative OSS-Fuzz-Gen / Naptime-style harness compiler/linker & plateau repair loop.

Closes two critical autonomous fuzzing gaps:
1. Build & Link Repair Loop:
   - Parses Clang/GCC/LLD/Cargo diagnostics (`missing-header`, `undeclared-identifier`,
     `signature-mismatch`, `undefined-symbol`)
   - Automatically locates missing `-I` header directories, qualifies namespaces or
     injects missing `#include`s, re-synthesizes `FuzzedDataProvider` calls from
     Clang `note: candidate function` signatures, and compiles/links missing
     project translation units or static libraries (`lib*.a`) without duplicate `main`s.
   - Optionally invokes an external LLM repair agent command (`--repair-agent-cmd`).
2. Zero-Coverage & Branch-Barrier Plateau Repair:
   - Executes a smoke libFuzzer + `llvm-profdata`/`llvm-cov` pass on the built harness.
   - Detects 0-branch / magic-guard plateaus via `runtime_feedback.enrich_coverage_with_barriers`,
     extracts magic constants / byte sequences / length thresholds from unreached source guards,
     generates barrier-unlocking corpus seeds + a libFuzzer `.dict`, and re-verifies
     that target branch/region coverage expands past the barrier.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
from pathlib import Path
from typing import Any

try:
    from compile_context import compile_database_path, compile_entry, semantic_flags
    from harness_synthesizer import _split_c_params, libfuzzer_fdp_source
    from runtime_feedback import enrich_coverage_with_barriers
except ModuleNotFoundError:
    from scripts.compile_context import compile_database_path, compile_entry, semantic_flags
    from scripts.harness_synthesizer import _split_c_params, libfuzzer_fdp_source
    from scripts.runtime_feedback import enrich_coverage_with_barriers


SYSTEM_SYMBOL_LIBS = {
    "inflate": "-lz",
    "deflate": "-lz",
    "crc32": "-lz",
    "uncompress": "-lz",
    "pthread_create": "-lpthread",
    "dlopen": "-ldl",
    "sin": "-lm",
    "cos": "-lm",
    "pow": "-lm",
}


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def parse_diagnostics(stderr: str) -> list[dict[str, Any]]:
    diagnostics: list[dict[str, Any]] = []
    for m in re.finditer(r"fatal error:\s*'([^']+)'\s*file not found", stderr):
        diagnostics.append({"kind": "missing-header", "header": m.group(1)})
    for m in re.finditer(
        r"error:\s*use of undeclared identifier\s*'([^']+)'(?:;\s*did you mean\s*'([^']+)'\?)?",
        stderr,
    ):
        diagnostics.append(
            {
                "kind": "undeclared-identifier",
                "identifier": m.group(1),
                "suggestion": m.group(2) or "",
            }
        )
    for m in re.finditer(
        r"error:\s*(?:no matching function for call to|too few arguments to function call|too many arguments to function call|cannot initialize a parameter of type)\s*([^\n]+)",
        stderr,
    ):
        candidates = re.findall(
            r"note:\s*candidate function[^:\n]*:\s*([^\n(]+)\(([^)\n]*)\)", stderr
        )
        declared = re.findall(
            r"note:\s*'([^']+)'\s*declared here\n\s*\d+\s*\|\s*([^\n(]+)\(([^)\n]*)\)",
            stderr,
        )
        cand_list = [{"decl": c[0].strip(), "params": c[1].strip()} for c in candidates]
        for sym_name, decl_prefix, decl_params in declared:
            cand_list.append({"decl": decl_prefix.strip(), "name": sym_name.strip(), "params": decl_params.strip()})
        diagnostics.append(
            {
                "kind": "signature-mismatch",
                "detail": m.group(1).strip(),
                "candidates": cand_list,
            }
        )
    for m in re.finditer(r"undefined reference to\s*[`']([^'\n]+)'", stderr):
        diagnostics.append({"kind": "undefined-symbol", "symbol": m.group(1).strip()})
    for m in re.finditer(r"Undefined symbols for architecture[^\n]*:\n\s*\"_?([^\"]+)\"", stderr):
        diagnostics.append({"kind": "undefined-symbol", "symbol": m.group(1).strip()})
    # Offline lockfile dependency cache misses (Cargo / Go / npm / pip)
    for m in re.finditer(
        r"(?:failed to download|no matching package named)\s+[`']([^`'\n]+)[`']",
        stderr,
    ):
        diagnostics.append(
            {
                "kind": "missing-offline-dependency",
                "ecosystem": "cargo",
                "dependency": m.group(1).strip(),
                "remediation": (
                    "Run single isolated 'scripts/krineon --campaign <C> hydrate-deps --source <SRC> --apply' "
                    "then register with '--use-hydrated-env' (or metadata.buildEnv)."
                ),
            }
        )
    if (
        not any(d["kind"] == "missing-offline-dependency" for d in diagnostics)
        and re.search(
            r"attempting to make an HTTP request, but --offline was specified|"
            r"as a (?:sparse|git) dependency[^\n]*--offline|"
            r"failed to load source for dependency|"
            r"module lookup disabled by GOPROXY=off|"
            r"\bENOTCACHED\b|"
            r"No matching distribution found for",
            stderr,
        )
    ):
        diagnostics.append(
            {
                "kind": "missing-offline-dependency",
                "ecosystem": "auto",
                "detail": stderr.strip()[-400:],
                "remediation": (
                    "Separate one-time locked dependency hydration ('scripts/krineon --campaign <C> "
                    "hydrate-deps --source <SRC> --apply') from offline builds using metadata.buildEnv."
                ),
            }
        )
    if not diagnostics and stderr.strip():
        diagnostics.append({"kind": "other-build-error", "detail": stderr.strip()[-800:]})
    return diagnostics


def _find_header_in_tree(source_root: Path, header_name: str) -> tuple[Path | None, Path | None]:
    target_parts = Path(header_name).parts
    basename = Path(header_name).name
    for candidate in sorted(source_root.rglob(basename)):
        if not candidate.is_file():
            continue
        if len(target_parts) > 1 and candidate.parts[-len(target_parts) :] == target_parts:
            inc_root = candidate.parents[len(target_parts) - 1]
            return inc_root, candidate
        return candidate.parent, candidate
    return None, None


def _find_symbol_declaration_in_headers(
    source_root: Path, identifier: str
) -> tuple[Path | None, str | None, list[dict[str, str]] | None]:
    for ext in ("*.h", "*.hh", "*.hpp", "*.hxx"):
        for hdr in sorted(source_root.rglob(ext)):
            txt = hdr.read_text(encoding="utf-8", errors="replace")
            m = re.search(
                rf"\b([A-Za-z_][A-Za-z0-9_:<>*&\s]*?)\s+{re.escape(identifier)}\s*\(([^;{{}}]*)\)\s*(?:;|\{{)",
                txt,
            )
            if not m:
                continue
            prefix = txt[: m.start()]
            ns_list: list[tuple[str, int]] = []
            depth = 0
            for tok in re.finditer(r"\bnamespace\s+([A-Za-z_][A-Za-z0-9_:]*)\s*\{|\{|\}", prefix):
                s = tok.group(0)
                if s.startswith("namespace"):
                    depth += 1
                    ns_list.append((tok.group(1), depth))
                elif s == "{":
                    depth += 1
                elif s == "}":
                    while ns_list and ns_list[-1][1] == depth:
                        ns_list.pop()
                    depth = max(0, depth - 1)
            ns = "::".join(item[0] for item in ns_list)
            return hdr, (f"{ns}::{identifier}" if ns else identifier), _split_c_params(m.group(2))
    return None, None, None


def _source_defines_main(path: Path) -> bool:
    txt = path.read_text(encoding="utf-8", errors="replace")
    return bool(re.search(r"\bint\s+main\s*\(|\bLLVMFuzzerTestOneInput\s*\(", txt))


def _compile_missing_units(
    source_root: Path,
    harness_path: Path,
    build_dir: Path,
    cxx: str,
    cc: str,
    include_flags: list[str],
    missing_symbols: list[str],
) -> list[str]:
    compiled_objs: list[str] = []
    obj_dir = build_dir / "repaired-objs"
    obj_dir.mkdir(parents=True, exist_ok=True)
    bare_names = {
        sym.split("(")[0].split("::")[-1].lstrip("_") for sym in missing_symbols if sym
    }
    candidates: list[Path] = []
    for ext in ("*.c", "*.cc", "*.cpp", "*.cxx"):
        for src in sorted(source_root.rglob(ext)):
            if src.resolve() == harness_path.resolve():
                continue
            if any(part in src.parts for part in ("CMakeFiles", ".build-volume", "harnesses", "tests", "test")):
                continue
            if _source_defines_main(src):
                continue
            txt = src.read_text(encoding="utf-8", errors="replace")
            if not bare_names or any(name in txt for name in bare_names):
                candidates.append(src)
    for src in candidates[:32]:
        is_c = src.suffix.lower() == ".c"
        driver = cc if is_c else cxx
        obj = obj_dir / (hashlib.sha256(str(src).encode()).hexdigest()[:12] + "_" + src.stem + ".o")
        cmd = [
            driver,
            "-c",
            "-fsanitize=fuzzer-no-link,address,undefined",
            "-fprofile-instr-generate",
            "-fcoverage-mapping",
            "-fno-omit-frame-pointer",
            "-g",
            *include_flags,
            str(src),
            "-o",
            str(obj),
        ]
        res = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=60)
        if res.returncode == 0 and obj.is_file():
            compiled_objs.append(str(obj))
    return compiled_objs


def _extract_barrier_seeds_and_tokens(
    source_root: Path, barriers: list[dict[str, Any]]
) -> tuple[list[bytes], list[str]]:
    seeds: list[bytes] = []
    dict_tokens: list[str] = []
    for barrier in barriers:
        rel_file = str(barrier.get("file") or "")
        src_file = Path(rel_file) if Path(rel_file).is_absolute() else (source_root / rel_file)
        guard_text = str(barrier.get("expression") or barrier.get("guard") or "")
        if src_file.is_file():
            lines = src_file.read_text(encoding="utf-8", errors="replace").splitlines()
            line_no = int(barrier.get("line") or 1)
            window = "\n".join(lines[max(0, line_no - 3) : min(len(lines), line_no + 4)])
            guard_text = guard_text + "\n" + window

        # Extract string literals e.g. memcmp(data, "KRN!", 4) or magic == "ABCD"
        for sm in re.finditer(r'"([A-Za-z0-9_!@#$%^&*+.:/-]{2,32})"', guard_text):
            raw_s = sm.group(1)
            dict_tokens.append(raw_s)
            seeds.append(raw_s.encode("utf-8") + b"\x00" * 16)

        # Extract hex constants e.g. 0x4b524e31 or 0xcafebabe
        for hm in re.finditer(r"\b0x([0-9a-fA-F]{2,16})\b", guard_text):
            hex_str = hm.group(1)
            if len(hex_str) % 2 == 1:
                hex_str = "0" + hex_str
            raw_bytes = bytes.fromhex(hex_str)
            for variant in (raw_bytes, raw_bytes[::-1]):
                seeds.append(variant + b"\x00" * 16)
                escaped = "".join(f"\\x{b:02x}" for b in variant)
                dict_tokens.append(escaped)

        # Extract decimal length/equality constants
        for dm in re.finditer(r"(?:size|len|length)\s*(?:<|<=|!=|==|>|>=)\s*(\d{1,4})\b", guard_text):
            n = min(4096, int(dm.group(1)))
            if n > 0:
                seeds.append(b"A" * n)
                seeds.append(b"A" * (n + 4))
    if seeds:
        # Also create combined prefix seeds (magic + payload)
        combined = b"".join(s[:4] for s in seeds[:3]) + b"\x01\x00\x00\x00PAYLOAD_DATA"
        seeds.append(combined)
    return seeds, list(dict.fromkeys(dict_tokens))


def _measure_llvm_coverage(
    fuzzer_bin: Path,
    corpus_dir: Path,
    work_dir: Path,
    source_root: Path,
    extra_args: list[str] | None = None,
) -> dict[str, Any]:
    profdata_bin = shutil.which("llvm-profdata")
    cov_bin = shutil.which("llvm-cov")
    profraw = work_dir / "smoke.profraw"
    if profraw.exists():
        profraw.unlink()
    env = dict(os.environ)
    env["LLVM_PROFILE_FILE"] = str(profraw)
    env["ASAN_OPTIONS"] = "detect_leaks=0"
    cmd = [
        str(fuzzer_bin),
        str(corpus_dir),
        "-runs=64",
        "-max_total_time=5",
        "-print_final_stats=1",
        *(extra_args or []),
    ]
    run = subprocess.run(cmd, env=env, check=False, capture_output=True, text=True, timeout=20)
    cov_edges = 0
    m_cov = re.search(r"\bcov:\s*(\d+)", run.stderr)
    if m_cov:
        cov_edges = int(m_cov.group(1))
    result: dict[str, Any] = {
        "returnCode": run.returncode,
        "crashedInSmoke": run.returncode != 0,
        "fuzzerEdges": cov_edges,
        "stderrTail": run.stderr[-1200:],
        "coveredBranches": 0,
        "totalBranches": 0,
        "coveredLines": 0,
        "barriers": [],
    }
    if not profdata_bin or not cov_bin or not profraw.is_file():
        return result
    profdata = work_dir / "smoke.profdata"
    merged = subprocess.run(
        [profdata_bin, "merge", "-sparse", str(profraw), "-o", str(profdata)],
        check=False,
        capture_output=True,
        text=True,
        timeout=15,
    )
    if merged.returncode != 0 or not profdata.is_file():
        return result
    exported = subprocess.run(
        [cov_bin, "export", str(fuzzer_bin), f"-instr-profile={profdata}"],
        check=False,
        capture_output=True,
        text=True,
        timeout=20,
    )
    if exported.returncode != 0 or not exported.stdout.strip():
        return result
    cov_json = json.loads(exported.stdout)
    source_resolved = source_root.resolve()
    covered_lines = 0
    covered_branches = 0
    total_branches = 0
    filtered_files: list[dict[str, Any]] = []
    for datum in cov_json.get("data", []):
        for fobj in datum.get("files", []):
            fname = Path(str(fobj.get("filename") or "")).resolve()
            try:
                rel = fname.relative_to(source_resolved).as_posix()
            except ValueError:
                continue
            if fname.name.startswith("harness."):
                continue
            f_copy = dict(fobj)
            f_copy["filename"] = rel
            filtered_files.append(f_copy)
            summary = fobj.get("summary", {})
            covered_lines += int((summary.get("lines") or {}).get("covered") or 0)
            for br in fobj.get("branches", []):
                if isinstance(br, list) and len(br) >= 6:
                    total_branches += 2
                    covered_branches += int(int(br[4]) > 0) + int(int(br[5]) > 0)
    enriched = enrich_coverage_with_barriers(
        {"data": [{"files": filtered_files}], "coverage": {"plateauReached": True, "newEdges": 0}},
        source_root,
    )
    result["coveredLines"] = covered_lines
    result["coveredBranches"] = covered_branches
    result["totalBranches"] = total_branches
    result["barriers"] = (enriched or {}).get("coverageBarriers", [])
    return result


def run_harness_repair_loop(
    *,
    harness_path: Path,
    source_root: Path,
    output_dir: Path,
    candidate: dict[str, Any],
    spec: dict[str, Any],
    campaign: Path | None = None,
    max_iterations: int = 6,
    repair_agent_cmd: str | None = None,
) -> dict[str, Any]:
    build_dir = output_dir / ".repair-build"
    build_dir.mkdir(parents=True, exist_ok=True)
    cxx = shutil.which("clang++") or "clang++"
    cc = shutil.which("clang") or "clang"
    fuzzer_bin = output_dir / "fuzzer"

    include_dirs: list[str] = []
    link_inputs: list[str] = []
    compile_flags: list[str] = []
    frozen_manifest = spec.get("frozenManifest")
    if frozen_manifest and Path(str(frozen_manifest)).is_file():
        fm = json.loads(Path(str(frozen_manifest)).read_text(encoding="utf-8"))
        for inc in fm.get("includeDirs", []):
            if inc not in include_dirs:
                include_dirs.append(str(inc))
        for lib in fm.get("libraries", []):
            if isinstance(lib, dict) and lib.get("path"):
                link_inputs.append(str(lib["path"]))
        source_value = ((candidate.get("source") or {}).get("path"))
        if source_value:
            source_file = (source_root / str(source_value)).resolve()
            compile_db = compile_database_path(
                source_root, frozen_manifest=Path(str(frozen_manifest))
            )
            if compile_db is not None:
                entry = compile_entry(compile_db, source_file)
                if entry is not None:
                    compile_flags = [
                        flag
                        for flag in semantic_flags(entry, source_file)
                        if flag not in {"-x", "c", "c-header"}
                        and not flag.startswith("-std=")
                    ]
    for inc in spec.get("includeDirs", []):
        p = (source_root / str(inc)).resolve() if not Path(str(inc)).is_absolute() else Path(str(inc))
        if p.is_dir() and str(p) not in include_dirs:
            include_dirs.append(str(p))
    if str(source_root) not in include_dirs:
        include_dirs.append(str(source_root))

    iterations: list[dict[str, Any]] = []
    compile_verified = False

    for attempt in range(1, max_iterations + 1):
        inc_flags = [f"-I{d}" for d in include_dirs]
        cmd = [
            cxx,
            "-std=c++17",
            "-fsanitize=fuzzer,address,undefined",
            "-fprofile-instr-generate",
            "-fcoverage-mapping",
            "-fno-omit-frame-pointer",
            "-g",
            *compile_flags,
            *inc_flags,
            str(harness_path),
            *link_inputs,
            "-o",
            str(fuzzer_bin),
        ]
        completed = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=90)
        if completed.returncode == 0 and fuzzer_bin.is_file():
            iterations.append(
                {
                    "attempt": attempt,
                    "status": "compiled",
                    "command": cmd,
                    "diagnostics": [],
                    "repairsApplied": [],
                }
            )
            compile_verified = True
            break

        diags = parse_diagnostics(completed.stderr)
        repairs: list[str] = []
        current_src = harness_path.read_text(encoding="utf-8")
        modified_src = current_src

        for diag in diags:
            kind = diag["kind"]
            if kind == "missing-header":
                hdr_name = str(diag["header"])
                inc_root, full_hdr = _find_header_in_tree(source_root, hdr_name)
                if inc_root and str(inc_root) not in include_dirs:
                    include_dirs.append(str(inc_root))
                    repairs.append(f"added-include-dir:{inc_root}")
                elif full_hdr and str(full_hdr.parent) not in include_dirs:
                    include_dirs.append(str(full_hdr.parent))
                    repairs.append(f"added-include-dir:{full_hdr.parent}")

            elif kind == "undeclared-identifier":
                ident = str(diag["identifier"])
                suggestion = str(diag.get("suggestion") or "")
                if suggestion and "::" in suggestion:
                    modified_src = re.sub(rf"\b{re.escape(ident)}\s*\(", f"{suggestion}(", modified_src)
                    repairs.append(f"qualified-identifier:{ident}->{suggestion}")
                else:
                    hdr, qualified, params = _find_symbol_declaration_in_headers(source_root, ident)
                    if hdr is not None:
                        if str(hdr.parent) not in include_dirs:
                            include_dirs.append(str(hdr.parent))
                        inc_stmt = f'#include "{hdr.name}"'
                        if inc_stmt not in modified_src:
                            modified_src = inc_stmt + "\n" + modified_src
                            repairs.append(f"injected-header:{hdr.name}")
                        if qualified and qualified != ident:
                            modified_src = re.sub(
                                rf"(?<!::)\b{re.escape(ident)}\s*\(",
                                f"{qualified}(",
                                modified_src,
                            )
                            repairs.append(f"qualified-namespace:{ident}->{qualified}")

            elif kind == "signature-mismatch":
                cands = diag.get("candidates", [])
                if cands:
                    cand = cands[0]
                    fn_tokens = str(cand["decl"]).split()
                    raw_fn = str(cand.get("name") or (fn_tokens[-1].lstrip("*&") if fn_tokens else ""))
                    # Preserve qualified namespace from current harness source if present
                    qual_m = re.search(rf"([A-Za-z_][A-Za-z0-9_:]*::{re.escape(raw_fn.split('::')[-1])})\s*\(", modified_src)
                    fn_name = qual_m.group(1) if qual_m else raw_fn
                    new_params = _split_c_params(str(cand["params"]))
                    existing_headers = re.findall(r'#include\s+"([^"]+)"', modified_src)
                    modified_src = libfuzzer_fdp_source(
                        {
                            "headers": existing_headers,
                            "function": fn_name,
                            "parameters": new_params,
                        }
                    )
                    repairs.append(f"resynthesized-fdp-signature:{fn_name}({cand['params']})")

            elif kind == "undefined-symbol":
                sym = str(diag["symbol"])
                for key, sys_lib in SYSTEM_SYMBOL_LIBS.items():
                    if key in sym and sys_lib not in link_inputs:
                        link_inputs.append(sys_lib)
                        repairs.append(f"linked-system-lib:{sys_lib}")
                new_objs = _compile_missing_units(
                    source_root,
                    harness_path,
                    build_dir,
                    cxx,
                    cc,
                    [f"-I{d}" for d in include_dirs],
                    [sym],
                )
                for obj in new_objs:
                    if obj not in link_inputs:
                        link_inputs.append(obj)
                        repairs.append(f"compiled-and-linked-unit:{Path(obj).name}")

        if not repairs and repair_agent_cmd:
            agent_proc = subprocess.run(
                shlex.split(repair_agent_cmd),
                input=json.dumps(
                    {
                        "attempt": attempt,
                        "harnessSource": modified_src,
                        "stderr": completed.stderr[-4000:],
                        "diagnostics": diags,
                        "includeDirs": include_dirs,
                        "linkInputs": link_inputs,
                    }
                ),
                check=False,
                capture_output=True,
                text=True,
                timeout=120,
            )
            if agent_proc.returncode == 0 and agent_proc.stdout.strip():
                patch = json.loads(agent_proc.stdout)
                if isinstance(patch.get("harnessSource"), str):
                    modified_src = patch["harnessSource"]
                    repairs.append("agent-patched-harness-source")
                for extra_link in patch.get("linkInputs", []):
                    if str(extra_link) not in link_inputs:
                        link_inputs.append(str(extra_link))
                        repairs.append(f"agent-added-link:{extra_link}")

        if modified_src != current_src:
            harness_path.write_text(modified_src, encoding="utf-8")

        iterations.append(
            {
                "attempt": attempt,
                "status": "repaired-retry" if repairs else "unrepaired-failure",
                "command": cmd,
                "stderrTail": completed.stderr[-1500:],
                "diagnostics": diags,
                "repairsApplied": repairs,
            }
        )
        if not repairs:
            break

    coverage_before: dict[str, Any] | None = None
    coverage_after: dict[str, Any] | None = None
    plateau_repairs: list[str] = []

    if compile_verified and fuzzer_bin.is_file():
        corpus_dir = output_dir / "corpus"
        corpus_dir.mkdir(parents=True, exist_ok=True)
        if not any(corpus_dir.iterdir()):
            (corpus_dir / "seed-00.bin").write_bytes(b"\x00\x01\x02\x03")
        coverage_before = _measure_llvm_coverage(fuzzer_bin, corpus_dir, build_dir, source_root)
        barriers = coverage_before.get("barriers", [])
        if barriers or coverage_before.get("coveredBranches", 0) == 0:
            seeds, tokens = _extract_barrier_seeds_and_tokens(source_root, barriers)
            for s_idx, seed_bytes in enumerate(seeds[:16]):
                seed_path = corpus_dir / f"barrier-seed-{s_idx:02d}.bin"
                seed_path.write_bytes(seed_bytes)
                plateau_repairs.append(f"synthesized-seed:{seed_path.name}")
            extra_fuzz_args: list[str] = []
            if tokens:
                dict_path = output_dir / "barrier.dict"
                dict_lines = [f'token_{i}="{tok}"' for i, tok in enumerate(tokens[:64])]
                dict_path.write_text("\n".join(dict_lines) + "\n", encoding="utf-8")
                extra_fuzz_args.append(f"-dict={dict_path}")
                plateau_repairs.append(f"synthesized-dictionary:{len(dict_lines)}-tokens")
            if plateau_repairs:
                coverage_after = _measure_llvm_coverage(
                    fuzzer_bin, corpus_dir, build_dir, source_root, extra_args=extra_fuzz_args
                )

    ledger = {
        "schemaVersion": 1,
        "producer": "krineon-build-repair-loop",
        "createdAt": utc_now(),
        "candidateId": candidate.get("id"),
        "compileVerified": compile_verified,
        "iterationsUsed": len(iterations),
        "iterations": iterations,
        "finalBinary": (
            {"path": str(fuzzer_bin), "sha256": sha256_file(fuzzer_bin)}
            if compile_verified and fuzzer_bin.is_file()
            else None
        ),
        "includeDirs": include_dirs,
        "compileFlags": compile_flags,
        "linkInputs": link_inputs,
        "coverageBefore": coverage_before,
        "coverageAfter": coverage_after,
        "plateauRepairs": plateau_repairs,
    }
    write_json(output_dir / "repair-ledger.json", ledger)

    if campaign is not None and (campaign / "campaign.json").is_file() and compile_verified and fuzzer_bin.is_file():
        try:
            rel_bin = fuzzer_bin.resolve().relative_to(campaign.resolve()).as_posix()
            camp_data = json.loads((campaign / "campaign.json").read_text(encoding="utf-8"))
            rows = [
                r
                for r in camp_data.get("frozenTargetArtifacts", [])
                if isinstance(r, dict) and r.get("path") != rel_bin
            ]
            rows.append(
                {
                    "path": rel_bin,
                    "sha256": sha256_file(fuzzer_bin),
                    "producer": "krineon-build-repair-loop",
                }
            )
            camp_data["frozenTargetArtifacts"] = rows
            write_json(campaign / "campaign.json", camp_data)
        except ValueError:
            pass

    return ledger
