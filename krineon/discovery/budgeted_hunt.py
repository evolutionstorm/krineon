"""Stateless compiler-native continuous test-input discovery (Phase 4 / P1 upgrade).

Supports bounded multi-round fuzzing (`--budget-minutes`, `--max-rounds`) across:
  - C / C++ `stdin` and `file` ingress via libFuzzer (`-fsanitize=fuzzer,address,undefined`,
    `-fsanitize-coverage=trace-cmp`, honoring `compile_commands.json` semantic flags)
  - Rust / Go / multi-file `TargetSpec.build_command` targets via a TargetSpec-native
    build + dictionary/boundary mutation runner (honoring `metadata.buildEnv`, e.g.
    hydrated offline `CARGO_HOME` / `GOMODCACHE`, and supporting both memory-safety
    and native integrity/boundary oracles)
  - Optional `AFL++` / `cargo-fuzz` / `SymCC` / `QSYM` capability detection

Persists all corpus inputs and candidate witnesses in the single CAS store, rotates
targets on coverage plateaus, and submits witnesses directly to `ProofKernel`.
Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import os
import random
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from krineon.discovery.cleanroom import is_cleanroom_excluded
from krineon.discovery.compile_ctx import extract_semantic_flags, find_compile_entry
from krineon.kernel import (
    ExecutionRequest,
    OracleId,
    ProofKernel,
    TargetKind,
    TargetSpec,
    VerdictStatus,
    evaluate_oracle,
)
from krineon.store import CampaignStore

_COV_LINE_RE = re.compile(r"\bcov:\s*(\d+)\b")
_ASCII_TOKEN_RE = re.compile(rb'"([A-Za-z0-9_:/.-]{3,20})"')
_SEED_SOURCE_SUFFIXES = frozenset(
    {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".rs", ".go", ".py", ".js", ".ts"}
)


def probe_compiler_backends() -> dict[str, dict[str, Any]]:
    """Detect available compiler-native fuzzing and coverage backends on the host."""
    clang = shutil.which("clang")
    clangxx = shutil.which("clang++")
    afl = shutil.which("afl-fuzz")
    cargo = shutil.which("cargo")
    cargo_fuzz = shutil.which("cargo-fuzz")
    symcc = shutil.which("symcc")
    qsym = shutil.which("qsym")
    return {
        "libfuzzer": {
            "available": bool(clangxx or clang),
            "compiler": clangxx or clang,
            "flags": ["-fsanitize=fuzzer,address,undefined", "-fsanitize-coverage=trace-cmp"],
        },
        "aflpp": {
            "available": bool(afl),
            "binary": afl,
            "cmplogEnv": {"AFL_LLVM_CMPLOG": "1", "AFL_LLVM_LAF_ALL": "1"},
        },
        "cargo_fuzz": {
            "available": bool(cargo and cargo_fuzz),
            "cargo": cargo,
            "binary": cargo_fuzz,
        },
        "symcc": {"available": bool(symcc), "binary": symcc},
        "qsym": {"available": bool(qsym), "binary": qsym},
    }


def extract_seed_tokens(source_root: Path, *, max_tokens: int = 48) -> list[bytes]:
    """Harvest short literal tokens from clean-room source files as dictionary/seed hints."""
    tokens: list[bytes] = []
    seen: set[bytes] = set()
    root = source_root.expanduser().resolve()
    for path in sorted(root.rglob("*")):
        if len(tokens) >= max_tokens:
            break
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(root).as_posix()
        if is_cleanroom_excluded(rel, exclude_markdown=True):
            continue
        if path.suffix.lower() not in _SEED_SOURCE_SUFFIXES:
            continue
        try:
            raw = path.read_bytes()[:65536]
        except OSError:
            continue
        for match in _ASCII_TOKEN_RE.finditer(raw):
            tok = match.group(1)
            if tok not in seen:
                seen.add(tok)
                tokens.append(tok)
                if len(tokens) >= max_tokens:
                    break
    return tokens


def _parse_max_coverage(stderr_text: str) -> int:
    values = [int(m.group(1)) for m in _COV_LINE_RE.finditer(stderr_text)]
    return max(values) if values else 0


def _c_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"')


def _compile_native_libfuzzer(spec: TargetSpec, work_dir: Path) -> Path | None:
    """Compile a libFuzzer harness for C/C++ GIT_BUILD targets (stdin OR file ingress)."""
    if spec.kind != TargetKind.GIT_BUILD or spec.ingress.kind not in {"stdin", "file"}:
        return None
    src_root = Path(spec.source_uri).expanduser().resolve()
    if not src_root.is_dir():
        return None

    c_sources: list[Path] = []
    cpp_sources: list[Path] = []
    for path in sorted(src_root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(src_root)
        if is_cleanroom_excluded(rel, exclude_markdown=True):
            continue
        if "test" in path.stem.lower() or "tests" in rel.parts:
            continue
        suf = path.suffix.lower()
        if suf == ".c":
            c_sources.append(path)
        elif suf in {".cc", ".cpp", ".cxx"}:
            cpp_sources.append(path)

    sources = c_sources + cpp_sources
    if not sources:
        return None

    is_cpp = bool(cpp_sources)
    compiler = shutil.which("clang++" if is_cpp else "clang")
    if not compiler:
        return None

    # Harvest semantic compiler flags from compile_commands.json if present
    extra_flags: list[str] = []
    comp_db = src_root / "compile_commands.json"
    if comp_db.is_file():
        seen_flags: set[str] = set()
        for src_file in sources:
            entry = find_compile_entry(comp_db, src_file)
            if entry is not None:
                for flag in extract_semantic_flags(entry, src_file):
                    if flag not in seen_flags:
                        seen_flags.add(flag)
                        extra_flags.append(flag)

    extern_decl = (
        'extern "C" int krineon_target_main(int argc, char **argv);'
        if is_cpp
        else "int krineon_target_main(int argc, char **argv);"
    )
    fuzzer_sig = (
        'extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)'
        if is_cpp
        else "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)"
    )

    static_argv_entries = [f'"{_c_escape(tok)}"' for tok in spec.ingress.argv]
    driver_ext = ".cpp" if is_cpp else ".c"
    driver_src = work_dir / f"krineon_fuzz_driver{driver_ext}"

    if spec.ingress.kind == "stdin":
        argv_init = ", ".join(['"target"', *static_argv_entries, "NULL"])
        argc_val = 1 + len(static_argv_entries)
        driver_src.write_text(
            "#include <stddef.h>\n"
            "#include <stdint.h>\n"
            "#include <stdio.h>\n"
            "#include <unistd.h>\n"
            f"{extern_decl}\n"
            f"{fuzzer_sig} {{\n"
            "    if (size == 0 || size > 4096) return 0;\n"
            "    int fds[2];\n"
            "    if (pipe(fds) != 0) return 0;\n"
            "    ssize_t ignored = write(fds[1], data, size);\n"
            "    (void)ignored;\n"
            "    close(fds[1]);\n"
            "    int saved_in = dup(STDIN_FILENO);\n"
            "    dup2(fds[0], STDIN_FILENO);\n"
            "    close(fds[0]);\n"
            "    setvbuf(stdin, NULL, _IONBF, 0);\n"
            "    clearerr(stdin);\n"
            f"    const char *cargv[] = {{ {argv_init} }};\n"
            f"    (void)krineon_target_main({argc_val}, (char **)cargv);\n"
            "    if (saved_in >= 0) {\n"
            "        dup2(saved_in, STDIN_FILENO);\n"
            "        close(saved_in);\n"
            "    }\n"
            "    return 0;\n"
            "}\n",
            encoding="utf-8",
        )
    else:
        argv_init = ", ".join(['"target"', *static_argv_entries, "tmpl", "NULL"])
        argc_val = 2 + len(static_argv_entries)
        driver_src.write_text(
            "#include <stddef.h>\n"
            "#include <stdint.h>\n"
            "#include <stdio.h>\n"
            "#include <stdlib.h>\n"
            "#include <unistd.h>\n"
            f"{extern_decl}\n"
            f"{fuzzer_sig} {{\n"
            "    if (size == 0 || size > 65536) return 0;\n"
            '    char tmpl[] = "/tmp/krineon_fuzz_XXXXXX";\n'
            "    int fd = mkstemp(tmpl);\n"
            "    if (fd < 0) return 0;\n"
            "    ssize_t ignored = write(fd, data, size);\n"
            "    (void)ignored;\n"
            "    close(fd);\n"
            f"    const char *cargv[] = {{ {argv_init} }};\n"
            f"    (void)krineon_target_main({argc_val}, (char **)cargv);\n"
            "    unlink(tmpl);\n"
            "    return 0;\n"
            "}\n",
            encoding="utf-8",
        )

    out_bin = work_dir / "fuzzer_bin"
    cmd = [
        compiler,
        "-O1",
        "-g",
        "-Dmain=krineon_target_main",
        "-fsanitize=fuzzer,address,undefined",
        "-fsanitize-coverage=trace-cmp",
        f"-I{src_root}",
        *extra_flags,
        *(str(p) for p in sources),
        str(driver_src),
        "-o",
        str(out_bin),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=90)
    if proc.returncode != 0 or not out_bin.is_file():
        return None
    return out_bin


def _generate_structured_candidates(
    baseline: bytes,
    tokens: list[bytes],
    *,
    oracle_id: OracleId,
    round_idx: int,
    max_candidates: int = 32,
) -> list[bytes]:
    """Generate dictionary, boundary, and mutation candidates for TargetSpec-native hunting."""
    rng = random.Random(0x4B524E00 + round_idx)
    candidates: list[bytes] = []
    seen: set[bytes] = set()

    def _add(blob: bytes) -> None:
        if blob and blob not in seen and len(candidates) < max_candidates:
            seen.add(blob)
            candidates.append(blob)

    # 1. Direct token & token-pair seeds
    for tok in tokens[:12]:
        _add(tok + b"\n")
        _add(tok + b" " + (baseline or b"ok"))
        if oracle_id == OracleId.NATIVE_PATH_ESCAPE:
            _add(b"{krineonProtectedDir}/" + tok + b"|{krineonNonce}\n")
            _add(b"../protected/" + tok + b"|{krineonNonce}\n")
        elif oracle_id == OracleId.NATIVE_INTEGRITY_BYPASS:
            _add(tok + b"|PAYLOAD={krineonNonce}\n")
        elif oracle_id == OracleId.NATIVE_COMMAND_EXEC:
            _add(tok + b":{krineonCanaryBin}\n")

    # 2. Boundary length & format mutations of baseline
    base = baseline or b"ok\n"
    for mult in (4, 16, 64):
        _add(base * mult)
    if tokens:
        for _ in range(min(12, max_candidates)):
            t = rng.choice(tokens)
            pos = rng.randint(0, len(base))
            _add(base[:pos] + t + base[pos:])
    if base:
        mutated = bytearray(base)
        idx = rng.randrange(len(mutated))
        mutated[idx] ^= 0xFF
        _add(bytes(mutated))

    return candidates


def _run_targetspec_mutation_round(
    spec: TargetSpec,
    kernel: ProofKernel,
    oracle_id: OracleId,
    *,
    tokens: list[bytes],
    round_idx: int,
    work_dir: Path,
    deadline: float,
) -> tuple[list[bytes], list[bytes]]:
    """Fallback hunter for Rust/Go/C++ targets built via TargetSpec.build_command + buildEnv."""
    driver = kernel.drivers.get(spec.kind)
    if driver is None:
        return [], []
    src_dir = work_dir / "src"
    out_dir = work_dir / "out"
    binary_path: Path | None = None
    if spec.kind == TargetKind.GIT_BUILD:
        try:
            kernel._materialize_source(spec, src_dir)
            binary_path = kernel._run_build(spec, src_dir, out_dir)
        except Exception:
            return [], []
    else:
        src_dir.mkdir(parents=True, exist_ok=True)

    observe_boundary = oracle_id in {
        OracleId.NATIVE_PATH_ESCAPE,
        OracleId.NATIVE_INTEGRITY_BYPASS,
        OracleId.NATIVE_COMMAND_EXEC,
    }
    observe_cmd = oracle_id == OracleId.NATIVE_COMMAND_EXEC
    candidates = _generate_structured_candidates(
        spec.benign_baseline,
        tokens,
        oracle_id=oracle_id,
        round_idx=round_idx,
    )
    tried: list[bytes] = []
    hits: list[bytes] = []
    for cand in candidates:
        if time.monotonic() >= deadline:
            break
        tried.append(cand)
        nonce = f"{round_idx:08x}{len(tried):08x}"
        try:
            tel = driver.execute(
                ExecutionRequest(
                    target_spec=spec,
                    work_dir=src_dir,
                    binary_path=binary_path,
                    witness_bytes=cand,
                    nonce_hex=nonce,
                    timeout_seconds=min(5.0, max(1.0, deadline - time.monotonic())),
                    observe_pc=(oracle_id == OracleId.CONTROLLED_PC),
                    observe_boundary=observe_boundary,
                    observe_command_exec=observe_cmd,
                )
            )
        except Exception:
            break
        if evaluate_oracle(oracle_id, tel).violated:
            hits.append(cand)
            break
    return tried, hits


def run_budgeted_hunt(
    store: CampaignStore,
    kernel: ProofKernel,
    spec_ids: list[str],
    *,
    oracle_id: OracleId = OracleId.ASAN_FAULT,
    budget_minutes: float = 0.25,
    max_rounds: int = 3,
    require_sandbox: bool | None = None,
) -> dict[str, Any]:
    """Run continuous budgeted compiler-native fuzzing across targets with plateau rotation."""
    started = time.monotonic()
    deadline = started + max(2.0, float(budget_minutes) * 60.0)
    backends = probe_compiler_backends()

    if not spec_ids:
        return {
            "stage": "hunt",
            "backends": backends,
            "roundsCompleted": 0,
            "corpusBlobsStored": 0,
            "witnessesSubmitted": 0,
            "confirmedVerdicts": [],
            "elapsedSeconds": 0.0,
        }

    confirmed_verdicts: list[dict[str, Any]] = []
    corpus_digests: set[str] = set()
    witness_digests: set[str] = set()
    round_history: list[dict[str, Any]] = []
    last_cov_by_spec: dict[str, int] = {}
    spec_cursor = 0
    is_memory_oracle = oracle_id in {OracleId.ASAN_FAULT, OracleId.UBSAN_FAULT}

    with tempfile.TemporaryDirectory(prefix="krineon-hunt-") as tmp:
        work_root = Path(tmp)
        compiled_cache: dict[str, Path | None] = {}

        for round_idx in range(1, max(1, int(max_rounds)) + 1):
            remaining = deadline - time.monotonic()
            if remaining <= 0.5:
                break

            spec_id = spec_ids[spec_cursor % len(spec_ids)]
            spec = kernel.registry.get(spec_id)
            round_dir = work_root / f"round-{round_idx}-{spec_id}"
            corpus_dir = round_dir / "corpus"
            crash_dir = round_dir / "crashes"
            corpus_dir.mkdir(parents=True, exist_ok=True)
            crash_dir.mkdir(parents=True, exist_ok=True)

            # Seed corpus from benign baseline + clean-room source literal tokens
            (corpus_dir / "seed-baseline").write_bytes(spec.benign_baseline or b"ok\n")
            tokens: list[bytes] = []
            if spec.kind == TargetKind.GIT_BUILD and Path(spec.source_uri).is_dir():
                tokens = extract_seed_tokens(Path(spec.source_uri))
            dict_path: Path | None = None
            if tokens:
                dict_path = round_dir / "tokens.dict"
                dict_path.write_text(
                    "\n".join(f'tok{i}="{t.decode("latin1")}"' for i, t in enumerate(tokens)) + "\n",
                    encoding="utf-8",
                )

            if is_memory_oracle and spec_id not in compiled_cache:
                bin_dir = work_root / f"bin-{spec_id}"
                bin_dir.mkdir(parents=True, exist_ok=True)
                compiled_cache[spec_id] = _compile_native_libfuzzer(spec, bin_dir)

            fuzzer_bin = compiled_cache.get(spec_id) if is_memory_oracle else None
            candidate_witnesses: list[bytes] = []
            driver_mode = "libfuzzer"
            max_cov = 0

            if fuzzer_bin is not None:
                per_round_sec = max(1, min(int(remaining), max(2, int((budget_minutes * 60.0) / max(1, max_rounds)))))
                cmd = [
                    str(fuzzer_bin),
                    str(corpus_dir),
                    f"-artifact_prefix={crash_dir}/",
                    f"-max_total_time={per_round_sec}",
                    "-use_value_profile=1",
                    "-max_len=256",
                ]
                if dict_path is not None:
                    cmd.append(f"-dict={dict_path}")

                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=per_round_sec + 20,
                )
                max_cov = _parse_max_coverage(proc.stderr)
                for item in sorted(corpus_dir.iterdir()):
                    if item.is_file():
                        corpus_digests.add(store.put_blob(item.read_bytes()))
                for artifact in sorted(crash_dir.iterdir()):
                    if artifact.is_file():
                        candidate_witnesses.append(artifact.read_bytes())
            else:
                driver_mode = "targetspec-mutation"
                tried, hits = _run_targetspec_mutation_round(
                    spec,
                    kernel,
                    oracle_id,
                    tokens=tokens,
                    round_idx=round_idx,
                    work_dir=round_dir / "ts-run",
                    deadline=min(deadline, time.monotonic() + max(2.0, remaining / max(1, max_rounds - round_idx + 1))),
                )
                max_cov = len(tried)
                for blob in tried:
                    corpus_digests.add(store.put_blob(blob))
                candidate_witnesses.extend(hits)

            prev_cov = last_cov_by_spec.get(spec_id, 0)
            plateau = max_cov <= prev_cov and round_idx > 1
            last_cov_by_spec[spec_id] = max(prev_cov, max_cov)

            # Persist candidate witnesses in CAS and submit directly to ProofKernel
            round_confirmed = 0
            for raw in candidate_witnesses:
                w_sha = store.put_blob(raw)
                if w_sha in witness_digests:
                    continue
                witness_digests.add(w_sha)
                store.upsert_node(
                    f"WIT-{w_sha[:16]}",
                    "witness",
                    fingerprint=w_sha,
                    payload={"specId": spec_id, "oracleId": oracle_id.value, "round": round_idx},
                    blob_sha256=w_sha,
                )
                receipt = kernel.verify(
                    spec_id,
                    oracle_id,
                    raw,
                    repetitions=2,
                    require_sandbox=require_sandbox,
                ).to_dict()
                verdict_row = store.record_receipt(receipt)
                if receipt.get("status") == VerdictStatus.CONFIRMED.value:
                    round_confirmed += 1
                    confirmed_verdicts.append(
                        {
                            "verdictId": verdict_row["id"],
                            "specId": spec_id,
                            "oracleId": oracle_id.value,
                            "witnessSha256": w_sha,
                            "proofTier": receipt.get("proofTier"),
                            "derivationSha256": receipt.get("derivationSha256"),
                        }
                    )

            round_history.append(
                {
                    "round": round_idx,
                    "specId": spec_id,
                    "driverMode": driver_mode,
                    "maxCov": max_cov,
                    "plateauRotated": plateau,
                    "confirmed": round_confirmed,
                }
            )
            if plateau or round_confirmed > 0 or len(spec_ids) > 1:
                spec_cursor += 1
            if round_confirmed > 0 and len(spec_ids) == 1:
                break

    return {
        "stage": "hunt",
        "backends": backends,
        "roundsCompleted": len(round_history),
        "rounds": round_history,
        "corpusBlobsStored": len(corpus_digests),
        "witnessesSubmitted": len(witness_digests),
        "confirmedVerdicts": confirmed_verdicts,
        "elapsedSeconds": round(time.monotonic() - started, 3),
    }
