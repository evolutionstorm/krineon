"""Stateless compiler-native continuous test-input discovery (Phase 4 / 5B).

Runs bounded multi-round fuzzing (`--budget-minutes`, `--max-rounds`) using
compiler instrumentation (`libFuzzer` with `-fsanitize-coverage=trace-cmp`,
`AFL++` + CmpLog, and optional `SymCC`/`QSYM` capability detection), persists
corpus inputs and candidate witnesses in the single CAS store, rotates targets
on coverage plateaus, and submits witnesses directly to `ProofKernel`.
Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from krineon.kernel import OracleId, ProofKernel, TargetKind, TargetSpec, VerdictStatus
from krineon.store import CampaignStore

_COV_LINE_RE = re.compile(r"\bcov:\s*(\d+)\b")
_ASCII_TOKEN_RE = re.compile(rb'"([A-Za-z0-9_:/.-]{3,16})"')


def probe_compiler_backends() -> dict[str, dict[str, Any]]:
    """Detect available compiler-native fuzzing and coverage backends on the host."""
    clang = shutil.which("clang")
    clangxx = shutil.which("clang++")
    afl = shutil.which("afl-fuzz")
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
        "symcc": {"available": bool(symcc), "binary": symcc},
        "qsym": {"available": bool(qsym), "binary": qsym},
    }


def extract_seed_tokens(source_root: Path, *, max_tokens: int = 32) -> list[bytes]:
    """Harvest short literal tokens from source files as dictionary/seed hints."""
    tokens: list[bytes] = []
    seen: set[bytes] = set()
    root = source_root.expanduser().resolve()
    for path in sorted(root.rglob("*")):
        if len(tokens) >= max_tokens:
            break
        if not path.is_file() or path.is_symlink():
            continue
        if path.suffix.lower() not in {".c", ".cc", ".cpp", ".h", ".hpp"}:
            continue
        raw = path.read_bytes()[:65536]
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


def _compile_stdin_fuzzer(spec: TargetSpec, work_dir: Path) -> Path | None:
    """Compile a libFuzzer harness driving a GIT_BUILD target's source files with trace-cmp."""
    clang = shutil.which("clang")
    if not clang or spec.kind != TargetKind.GIT_BUILD:
        return None
    src_root = Path(spec.source_uri).expanduser().resolve()
    if not src_root.is_dir():
        return None
    c_files = sorted(
        p
        for p in src_root.rglob("*.c")
        if p.is_file()
        and not p.is_symlink()
        and "test" not in p.stem.lower()
        and "tests" not in p.relative_to(src_root).parts
    )
    if not c_files:
        return None

    # Build a clean libFuzzer wrapper that calls main() via renamed entry or feeds stdin via fmemopen
    driver_c = work_dir / "krineon_fuzz_driver.c"
    driver_c.write_text(
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "#include <unistd.h>\n"
        "int krineon_target_main(int argc, char **argv);\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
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
        "    char arg0[] = \"target\";\n"
        "    char *argv[] = { arg0, NULL };\n"
        "    (void)krineon_target_main(1, argv);\n"
        "    if (saved_in >= 0) {\n"
        "        dup2(saved_in, STDIN_FILENO);\n"
        "        close(saved_in);\n"
        "    }\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8",
    )

    out_bin = work_dir / "fuzzer_bin"
    cmd = [
        clang,
        "-O1",
        "-g",
        "-Dmain=krineon_target_main",
        "-fsanitize=fuzzer,address,undefined",
        "-fsanitize-coverage=trace-cmp",
        f"-I{src_root}",
        *(str(p) for p in c_files),
        str(driver_c),
        "-o",
        str(out_bin),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=60)
    if proc.returncode != 0 or not out_bin.is_file():
        return None
    return out_bin


def run_budgeted_hunt(
    store: CampaignStore,
    kernel: ProofKernel,
    spec_ids: list[str],
    *,
    oracle_id: OracleId = OracleId.ASAN_FAULT,
    budget_minutes: float = 0.25,
    max_rounds: int = 3,
    require_sandbox: bool = False,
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

            # Seed corpus from benign baseline + source literal tokens
            (corpus_dir / "seed-baseline").write_bytes(spec.benign_baseline or b"ok\n")
            if spec.kind == TargetKind.GIT_BUILD and Path(spec.source_uri).is_dir():
                tokens = extract_seed_tokens(Path(spec.source_uri))
                if tokens:
                    dict_path = round_dir / "tokens.dict"
                    dict_path.write_text(
                        "\n".join(f'tok{i}="{t.decode("latin1")}"' for i, t in enumerate(tokens)) + "\n",
                        encoding="utf-8",
                    )
                else:
                    dict_path = None
            else:
                dict_path = None

            if spec_id not in compiled_cache:
                bin_dir = work_root / f"bin-{spec_id}"
                bin_dir.mkdir(parents=True, exist_ok=True)
                compiled_cache[spec_id] = _compile_stdin_fuzzer(spec, bin_dir)

            fuzzer_bin = compiled_cache[spec_id]
            if fuzzer_bin is None:
                round_history.append(
                    {"round": round_idx, "specId": spec_id, "status": "no-compiler-driver"}
                )
                spec_cursor += 1
                continue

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
            prev_cov = last_cov_by_spec.get(spec_id, 0)
            plateau = max_cov <= prev_cov and round_idx > 1
            last_cov_by_spec[spec_id] = max(prev_cov, max_cov)

            # Persist all corpus items into the single CAS
            for item in sorted(corpus_dir.iterdir()):
                if item.is_file():
                    digest = store.put_blob(item.read_bytes())
                    corpus_digests.add(digest)

            # Persist candidate crash witnesses in CAS and submit directly to ProofKernel
            round_confirmed = 0
            for artifact in sorted(crash_dir.iterdir()):
                if not artifact.is_file():
                    continue
                raw = artifact.read_bytes()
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
