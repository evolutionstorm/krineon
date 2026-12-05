#!/usr/bin/env python3
"""Build and freeze components across CMake, Make, Autotools, Meson, Cargo, or single-file targets.

Supports:
- Out-of-tree writable build volumes and persistent dependency caches
- Automatic `compile_commands.json` generation (`CMAKE_EXPORT_COMPILE_COMMANDS=ON`, `bear`,
  or Krineon's built-in compiler-interceptor shim when `bear` is unavailable)
- Whole-program LLVM bitcode extraction (`wllvm`/`extract-bc` or `compile_commands.json` ->
  `clang -emit-llvm -c` + `llvm-link` -> `module.bc`)
- Static library (`lib*.a`), header directory, and ASan/UBSan/coverage provenance harvesting
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any


INTERCEPTOR_SCRIPT = """#!/usr/bin/env python3
import fcntl, json, os, subprocess, sys
from pathlib import Path

real = os.environ["KRINEON_REAL_CXX" if Path(sys.argv[0]).name in {"c++", "clang++", "g++"} else "KRINEON_REAL_CC"]
log_path = Path(os.environ["KRINEON_CC_LOG"])
extra = [x for x in os.environ.get("KRINEON_INJECT_FLAGS", "").split(" ") if x]
argv = sys.argv[1:]
is_compile = "-c" in argv
cmd = [real, *extra, *argv]
res = subprocess.run(cmd)
if res.returncode == 0 and is_compile:
    src = None
    out = None
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "-o" and i + 1 < len(argv):
            out = argv[i + 1]
            i += 2
            continue
        if a in {"-I", "-isystem", "-include", "-D", "-U", "-MF", "-MT", "-MQ", "-target", "-arch"}:
            i += 2
            continue
        if not a.startswith("-") and Path(a).suffix.lower() in {".c", ".cc", ".cpp", ".cxx", ".m", ".mm"}:
            src = a
        i += 1
    if src:
        cwd = os.getcwd()
        entry = {"directory": cwd, "file": str((Path(cwd) / src).resolve()), "arguments": cmd}
        if out:
            entry["output"] = str((Path(cwd) / out).resolve())
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a+", encoding="utf-8") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            fh.write(json.dumps(entry) + "\\n")
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
raise SystemExit(res.returncode)
"""


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def artifact(path: Path) -> dict[str, Any]:
    return {"path": str(path), "sha256": sha256(path), "size": path.stat().st_size}


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    os.replace(temporary, path)


def resolve_under(root: Path, value: str, label: str, *, allow_dir: bool = False) -> Path:
    candidate = (root / value).resolve()
    try:
        candidate.relative_to(root)
    except ValueError as error:
        raise RuntimeError(f"{label} escapes component root") from error
    if allow_dir:
        if not candidate.exists():
            raise RuntimeError(f"{label} is missing: {candidate}")
    elif not candidate.is_file():
        raise RuntimeError(f"{label} is missing: {candidate}")
    return candidate


def detect_build_system(source_root: Path, spec: dict[str, Any]) -> str:
    explicit = str(spec.get("buildSystem") or "auto").lower()
    if explicit != "auto":
        return explicit
    if spec.get("source"):
        return "single-file"
    if spec.get("buildCommand"):
        return "custom"
    if (source_root / "CMakeLists.txt").is_file():
        return "cmake"
    if (source_root / "Cargo.toml").is_file():
        return "cargo"
    if (source_root / "meson.build").is_file():
        return "meson"
    if (source_root / "configure").is_file():
        return "autotools"
    if (source_root / "Makefile").is_file() or (source_root / "GNUmakefile").is_file():
        return "make"
    raise RuntimeError(f"unable to auto-detect build system in {source_root}")


def resolve_compiler_pair(requested_cxx: str | None) -> tuple[Path, Path]:
    cxx_name = requested_cxx or "clang++"
    cxx_val = shutil.which(cxx_name) if not Path(cxx_name).is_absolute() else cxx_name
    if not cxx_val:
        raise RuntimeError(f"compiler is unavailable: {cxx_name}")
    cxx = Path(cxx_val).absolute()
    if "clang++" in cxx.name:
        cc_candidate = cxx.with_name(cxx.name.replace("clang++", "clang"))
        cc_val = str(cc_candidate) if cc_candidate.exists() else (shutil.which("clang") or str(cxx))
    elif "g++" in cxx.name:
        cc_candidate = cxx.with_name(cxx.name.replace("g++", "gcc"))
        cc_val = str(cc_candidate) if cc_candidate.exists() else (shutil.which("gcc") or str(cxx))
    else:
        cc_val = shutil.which("clang") or shutil.which("cc") or str(cxx)
    return Path(cc_val).absolute(), cxx


def create_interceptor_shims(
    shim_dir: Path,
    cc: Path,
    cxx: Path,
    log_path: Path,
    inject_flags: list[str],
    base_env: dict[str, str],
) -> dict[str, str]:
    shim_dir.mkdir(parents=True, exist_ok=True)
    for name in ("cc", "clang", "gcc", "c++", "clang++", "g++"):
        wrapper = shim_dir / name
        wrapper.write_text(INTERCEPTOR_SCRIPT, encoding="utf-8")
        wrapper.chmod(0o755)
    env = dict(base_env)
    env["KRINEON_REAL_CC"] = str(cc)
    env["KRINEON_REAL_CXX"] = str(cxx)
    env["KRINEON_CC_LOG"] = str(log_path)
    env["KRINEON_INJECT_FLAGS"] = " ".join(inject_flags)
    env["CC"] = str(shim_dir / "clang")
    env["CXX"] = str(shim_dir / "clang++")
    env["PATH"] = f"{shim_dir}:{env.get('PATH', '')}"
    return env


def check_sanitizer_symbols(binary: Path) -> dict[str, bool]:
    strings = subprocess.run(
        ["strings", str(binary)], check=False, capture_output=True, text=True, timeout=30
    )
    nm = subprocess.run(
        ["nm", str(binary)], check=False, capture_output=True, text=True, timeout=30
    )
    combined = strings.stdout + "\n" + nm.stdout
    return {
        "address": "__asan_" in combined,
        "undefined": "__ubsan_" in combined,
    }


def is_elf_or_macho_executable(path: Path) -> bool:
    if not path.is_file() or path.is_symlink():
        return False
    if path.suffix in {".o", ".a", ".so", ".dylib", ".bc", ".ll", ".json", ".cmake", ".ninja", ".txt", ".py", ".sh"}:
        return False
    mode = path.stat().st_mode
    if not (mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)):
        return False
    try:
        with path.open("rb") as fh:
            magic = fh.read(4)
    except OSError:
        return False
    return magic in {b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe"}


def discover_include_dirs(source_root: Path, compile_commands: list[dict[str, Any]]) -> list[str]:
    dirs: set[str] = set()
    for candidate in ("include", "src", "."):
        d = (source_root / candidate).resolve()
        if d.is_dir():
            dirs.add(str(d))
    for entry in compile_commands:
        base = Path(str(entry.get("directory") or source_root))
        args = entry.get("arguments")
        if not isinstance(args, list):
            args = shlex.split(str(entry.get("command") or ""))
        idx = 0
        while idx < len(args):
            token = str(args[idx])
            if token in {"-I", "-isystem"} and idx + 1 < len(args):
                inc = (base / str(args[idx + 1])).resolve()
                if inc.is_dir():
                    dirs.add(str(inc))
                idx += 2
                continue
            if token.startswith("-I") and len(token) > 2:
                inc = (base / token[2:]).resolve()
                if inc.is_dir():
                    dirs.add(str(inc))
            idx += 1
    return sorted(dirs)


def extract_llvm_bitcode(
    compile_commands_path: Path,
    output_bc: Path,
    cc: Path,
    cxx: Path,
    timeout: int = 180,
) -> dict[str, Any]:
    llvm_link = shutil.which("llvm-link")
    if not llvm_link:
        return {"status": "unavailable", "reason": "llvm-link is not installed"}
    if not compile_commands_path.is_file():
        return {"status": "unavailable", "reason": "compile_commands.json is absent"}
    entries = json.loads(compile_commands_path.read_text(encoding="utf-8"))
    if not isinstance(entries, list) or not entries:
        return {"status": "empty", "reason": "compile_commands.json has no translation units"}
    bc_dir = output_bc.parent / ".bitcode-units"
    bc_dir.mkdir(parents=True, exist_ok=True)
    bc_files: list[Path] = []
    errors: list[str] = []
    seen_sources: set[str] = set()
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            continue
        file_val = str(entry.get("file") or "")
        directory = Path(str(entry.get("directory") or output_bc.parent))
        src_path = (directory / file_val).resolve() if file_val else None
        if src_path is None or not src_path.is_file():
            continue
        if str(src_path) in seen_sources:
            continue
        seen_sources.add(str(src_path))
        raw_args = entry.get("arguments")
        if not isinstance(raw_args, list):
            raw_args = shlex.split(str(entry.get("command") or ""))
        filtered: list[str] = []
        skip_next = False
        for i, arg in enumerate(raw_args[1:], start=1):
            s = str(arg)
            if skip_next:
                skip_next = False
                continue
            if s in {"-o", "-MF", "-MT", "-MQ"}:
                skip_next = True
                continue
            if s in {"-c", "-MD", "-MMD", "-MP"}:
                continue
            if s.startswith(("-fsanitize", "-fprofile-instr", "-fcoverage-mapping", "-O")):
                continue
            if not s.startswith("-") and (
                (directory / s).resolve() == src_path or Path(s).name == src_path.name
            ):
                continue
            if s == file_val:
                continue
            filtered.append(s)
        is_cpp = src_path.suffix.lower() in {".cc", ".cpp", ".cxx", ".mm"}
        driver = cxx if is_cpp else cc
        unit_bc = bc_dir / f"unit-{idx:04d}.bc"
        cmd = [
            str(driver),
            "-emit-llvm",
            "-c",
            "-g",
            "-O1",
            "-Xclang",
            "-disable-llvm-optzns",
            *filtered,
            str(src_path),
            "-o",
            str(unit_bc),
        ]
        res = subprocess.run(
            cmd, cwd=str(directory), check=False, capture_output=True, text=True, timeout=timeout
        )
        if res.returncode == 0 and unit_bc.is_file():
            bc_files.append(unit_bc)
        else:
            errors.append(f"{src_path.name}: {res.stderr.strip()[:240]}")
    if not bc_files:
        return {"status": "failed", "reason": "; ".join(errors[:5]) or "no bitcode units compiled"}
    llvm_nm = shutil.which("llvm-nm")
    excluded_entry_units: list[str] = []
    if llvm_nm and len(bc_files) > 1:
        filtered_bc: list[Path] = []
        for unit in bc_files:
            symbols = subprocess.run(
                [llvm_nm, "--defined-only", str(unit)],
                check=False,
                capture_output=True,
                text=True,
                timeout=min(timeout, 30),
            )
            if re.search(r"\b(?:main|LLVMFuzzerTestOneInput)$", symbols.stdout, re.M):
                excluded_entry_units.append(unit.name)
            else:
                filtered_bc.append(unit)
        if filtered_bc:
            bc_files = filtered_bc
    linked = subprocess.run(
        [llvm_link, *[str(p) for p in bc_files], "-o", str(output_bc)],
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if linked.returncode != 0 or not output_bc.is_file():
        return {"status": "failed", "reason": linked.stderr.strip()[:500]}
    return {
        "status": "completed",
        "module": artifact(output_bc),
        "unitCount": len(bc_files),
        "excludedEntryUnits": excluded_entry_units,
        "warnings": errors[:5],
    }


def register_in_campaign(output: Path, binary: Path, manifest_path: Path, manifest_sha: str) -> None:
    for parent in (output, *output.parents):
        campaign_path = parent / "campaign.json"
        if not campaign_path.is_file():
            continue
        campaign = json.loads(campaign_path.read_text(encoding="utf-8"))
        try:
            relative_binary = binary.relative_to(parent).as_posix()
            relative_manifest = manifest_path.relative_to(parent).as_posix()
        except ValueError:
            break
        rows = campaign.get("frozenTargetArtifacts")
        if not isinstance(rows, list):
            rows = []
        rows = [
            row
            for row in rows
            if not isinstance(row, dict) or row.get("path") != relative_binary
        ]
        rows.append(
            {
                "path": relative_binary,
                "sha256": manifest_sha,
                "manifest": relative_manifest,
                "producer": "krineon-component-freeze",
            }
        )
        campaign["frozenTargetArtifacts"] = rows
        write_json(campaign_path, campaign)
        break


def build_and_freeze(
    spec: dict[str, Any],
    component_root: Path,
    output: Path,
    *,
    compiler_override: str | None = None,
    build_dir: Path | None = None,
    cache_dir: Path | None = None,
    extract_bitcode: bool | None = None,
    timeout: int = 300,
    spec_path: Path | None = None,
) -> dict[str, Any]:
    if output.exists() and any(output.iterdir()):
        raise RuntimeError("output directory must be empty")
    output.mkdir(parents=True, exist_ok=True)

    source_root = (
        resolve_under(component_root, str(spec["sourceRoot"]), "sourceRoot", allow_dir=True)
        if spec.get("sourceRoot")
        else component_root
    )
    system = detect_build_system(source_root, spec)
    name = str(spec.get("name") or source_root.name)
    require_sanitizers = bool(spec.get("requireSanitizers", system != "cargo"))
    do_bitcode = bool(spec.get("extractBitcode") if extract_bitcode is None else extract_bitcode)

    cc, cxx = resolve_compiler_pair(compiler_override or spec.get("compiler"))
    version = subprocess.run(
        [str(cxx), "--version"], check=False, capture_output=True, text=True, timeout=30
    )
    compiler_version = version.stdout.splitlines()[0] if version.stdout else str(cxx)

    if system == "single-file":
        source = resolve_under(component_root, str(spec["source"]), "source")
        flags = [str(value) for value in spec.get("compilerFlags", [])]
        required = {"-fsanitize=address,undefined", "-fno-omit-frame-pointer"}
        if require_sanitizers and not required.issubset(set(flags)):
            raise RuntimeError("component must enable ASan, UBSan, and frame pointers")
        binary = output / name
        command = [str(cxx), *flags, str(source), "-o", str(binary)]
        completed = subprocess.run(
            command, check=False, capture_output=True, text=True, timeout=timeout
        )
        (output / "build.stdout").write_text(completed.stdout, encoding="utf-8")
        (output / "build.stderr").write_text(completed.stderr, encoding="utf-8")
        if completed.returncode != 0 or not binary.is_file():
            raise RuntimeError("instrumented component build failed")
        sanitizer_symbols = check_sanitizer_symbols(binary)
        if require_sanitizers and not all(sanitizer_symbols.values()):
            raise RuntimeError("built binary does not contain both ASan and UBSan instrumentation")
        corpus_specs = spec.get("corpus", [])
        corpus = [resolve_under(component_root, str(value), "corpus input") for value in corpus_specs]
        if not corpus:
            raise RuntimeError("component corpus is empty")
        cc_db = output / "compile_commands.json"
        write_json(
            cc_db,
            [
                {
                    "directory": str(component_root),
                    "file": str(source),
                    "arguments": [str(cxx), *flags, "-c", str(source)],
                }
            ],
        )
        bitcode_info = (
            extract_llvm_bitcode(cc_db, output / "module.bc", cc, cxx, timeout=timeout)
            if do_bitcode
            else None
        )
        manifest: dict[str, Any] = {
            "schemaVersion": 1,
            "producer": "krineon-component-freeze",
            "buildSystem": "single-file",
            "createdAt": dt.datetime.now(dt.timezone.utc).isoformat(),
            "name": name,
            "source": artifact(source),
            "compiler": {**artifact(cxx), "version": compiler_version},
            "command": command,
            "sanitizers": sanitizer_symbols,
            "binary": artifact(binary),
            "libraries": [],
            "includeDirs": discover_include_dirs(source_root, []),
            "compileCommands": artifact(cc_db),
            "bitcode": bitcode_info,
            "corpus": [artifact(path) for path in corpus],
            "buildStdout": artifact(output / "build.stdout"),
            "buildStderr": artifact(output / "build.stderr"),
        }
        if spec_path is not None:
            manifest["spec"] = artifact(spec_path)
        manifest_file = output / "frozen-component.json"
        write_json(manifest_file, manifest)
        register_in_campaign(output, binary, manifest_file, manifest["binary"]["sha256"])
        return manifest

    work_build = (build_dir or (output / ".build-volume")).expanduser().resolve()
    work_build.mkdir(parents=True, exist_ok=True)
    work_cache = (cache_dir or (work_build / ".deps-cache")).expanduser().resolve()
    work_cache.mkdir(parents=True, exist_ok=True)

    extra_flags = [
        str(x)
        for x in spec.get(
            "compilerFlags",
            [
                "-fsanitize=address,undefined",
                "-fno-omit-frame-pointer",
                "-fprofile-instr-generate",
                "-fcoverage-mapping",
                "-g",
            ]
            if require_sanitizers
            else ["-g", "-O1"],
        )
    ]
    flag_str = " ".join(extra_flags)
    base_env = dict(os.environ)
    base_env["CCACHE_DIR"] = str(work_cache / "ccache")
    base_env["CARGO_HOME"] = str(work_cache / "cargo-home")
    shim_log = work_build / "intercepted-compile-commands.jsonl"
    if shim_log.exists():
        shim_log.unlink()
    shim_env = create_interceptor_shims(
        work_build / ".krineon-shims", cc, cxx, shim_log, extra_flags, base_env
    )

    commands_executed: list[list[str]] = []
    stdout_chunks: list[str] = []
    stderr_chunks: list[str] = []

    def run_step(cmd: list[str], cwd: Path, env: dict[str, str]) -> None:
        commands_executed.append(cmd)
        completed = subprocess.run(
            cmd, cwd=str(cwd), env=env, check=False, capture_output=True, text=True, timeout=timeout
        )
        stdout_chunks.append(completed.stdout)
        stderr_chunks.append(completed.stderr)
        if completed.returncode != 0:
            (output / "build.stdout").write_text("\n".join(stdout_chunks), encoding="utf-8")
            (output / "build.stderr").write_text("\n".join(stderr_chunks), encoding="utf-8")
            raise RuntimeError(
                f"{system} build step failed ({' '.join(cmd[:4])}): {completed.stderr[-1500:]}"
            )

    if system == "cmake":
        cmake_bin = shutil.which("cmake")
        if not cmake_bin:
            raise RuntimeError("cmake is unavailable")
        generator = ["-G", "Ninja"] if shutil.which("ninja") else []
        cfg_cmd = [
            cmake_bin,
            "-S",
            str(source_root),
            "-B",
            str(work_build / "cmake-out"),
            *generator,
            "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
            "-DCMAKE_BUILD_TYPE=RelWithDebInfo",
            f"-DCMAKE_C_COMPILER={cc}",
            f"-DCMAKE_CXX_COMPILER={cxx}",
            f"-DCMAKE_C_FLAGS={flag_str}",
            f"-DCMAKE_CXX_FLAGS={flag_str}",
            f"-DCMAKE_EXE_LINKER_FLAGS={flag_str}",
            f"-DCMAKE_SHARED_LINKER_FLAGS={flag_str}",
            f"-DCMAKE_MODULE_LINKER_FLAGS={flag_str}",
            *[str(a) for a in spec.get("cmakeArgs", [])],
        ]
        run_step(cfg_cmd, source_root, base_env)
        build_cmd = [cmake_bin, "--build", str(work_build / "cmake-out"), "--parallel"]
        if spec.get("target"):
            build_cmd.extend(["--target", str(spec["target"])])
        run_step(build_cmd, source_root, base_env)
        search_root = work_build / "cmake-out"
    elif system == "cargo":
        cargo_bin = shutil.which("cargo")
        if not cargo_bin:
            raise RuntimeError("cargo is unavailable")
        cargo_env = dict(base_env)
        cargo_target = work_build / "cargo-target"
        cargo_env["CARGO_TARGET_DIR"] = str(cargo_target)
        if spec.get("rustflags"):
            cargo_env["RUSTFLAGS"] = str(spec["rustflags"])
        cargo_cmd = [cargo_bin, "build", "--manifest-path", str(source_root / "Cargo.toml")]
        if (source_root / ".cargo" / "config.toml").is_file() or spec.get("offline"):
            cargo_cmd.append("--offline")
        if spec.get("target"):
            cargo_cmd.extend(["--bin", str(spec["target"])])
        run_step(cargo_cmd, source_root, cargo_env)
        search_root = cargo_target / "debug"
    elif system == "autotools":
        autotools_dir = work_build / "autotools-out"
        autotools_dir.mkdir(parents=True, exist_ok=True)
        run_step([str(source_root / "configure")], autotools_dir, shim_env)
        run_step(["make", f"-j{os.cpu_count() or 2}"], autotools_dir, shim_env)
        search_root = autotools_dir
    elif system == "meson":
        meson_bin = shutil.which("meson")
        if not meson_bin:
            raise RuntimeError("meson is unavailable")
        meson_dir = work_build / "meson-out"
        setup_cmd = [meson_bin, "setup"]
        if (meson_dir / "meson-private" / "coredata.dat").is_file():
            setup_cmd.append("--reconfigure")
        setup_cmd.extend((str(meson_dir), str(source_root)))
        run_step(setup_cmd, source_root, shim_env)
        run_step([meson_bin, "compile", "-C", str(meson_dir)], source_root, shim_env)
        search_root = meson_dir
    elif system == "make":
        make_copy = work_build / "make-src"
        if make_copy.exists():
            shutil.rmtree(make_copy)
        shutil.copytree(source_root, make_copy, symlinks=True)
        make_cmd = ["make", f"-j{os.cpu_count() or 2}"]
        if spec.get("target"):
            make_cmd.append(str(spec["target"]))
        bear_bin = shutil.which("bear")
        if bear_bin:
            make_cmd = [bear_bin, "--output", str(work_build / "compile_commands.json"), "--", *make_cmd]
        run_step(make_cmd, make_copy, shim_env)
        search_root = make_copy
    elif system == "custom":
        custom_cmd = [str(x) for x in spec.get("buildCommand", [])]
        if not custom_cmd:
            raise RuntimeError("custom buildSystem requires buildCommand")
        run_step(custom_cmd, source_root, shim_env)
        search_root = work_build
    else:
        raise RuntimeError(f"unsupported buildSystem: {system}")

    (output / "build.stdout").write_text("\n".join(stdout_chunks), encoding="utf-8")
    (output / "build.stderr").write_text("\n".join(stderr_chunks), encoding="utf-8")

    cc_db_out = output / "compile_commands.json"
    cmake_cc = search_root / "compile_commands.json"
    bear_cc = work_build / "compile_commands.json"
    if cmake_cc.is_file():
        shutil.copy2(cmake_cc, cc_db_out)
    elif bear_cc.is_file():
        shutil.copy2(bear_cc, cc_db_out)
    elif shim_log.is_file():
        entries = [
            json.loads(line)
            for line in shim_log.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        write_json(cc_db_out, entries)
    else:
        write_json(cc_db_out, [])

    cc_entries = json.loads(cc_db_out.read_text(encoding="utf-8"))
    libraries: list[dict[str, Any]] = []
    lib_dir = output / "libs"
    for lib in sorted(search_root.rglob("lib*.a")):
        if ".krineon-shims" in lib.parts or "CMakeFiles" in lib.parts:
            continue
        lib_dir.mkdir(parents=True, exist_ok=True)
        copied_lib = lib_dir / lib.name
        shutil.copy2(lib, copied_lib)
        libraries.append(artifact(copied_lib))

    executables = [
        p
        for p in sorted(search_root.rglob("*"))
        if "CMakeFiles" not in p.parts
        and ".krineon-shims" not in p.parts
        and "deps" not in p.parts
        and "build" not in p.parts[-2:-1]
        and is_elf_or_macho_executable(p)
    ]
    selected_bin: Path | None = None
    target_name = str(spec.get("target") or name)
    for exe in executables:
        if exe.name == target_name:
            selected_bin = exe
            break
    if selected_bin is None and executables:
        selected_bin = executables[0]

    binary_record: dict[str, Any] | None = None
    sanitizer_symbols = {"address": False, "undefined": False}
    if selected_bin is not None:
        frozen_bin = output / selected_bin.name
        shutil.copy2(selected_bin, frozen_bin)
        frozen_bin.chmod(0o755)
        sanitizer_symbols = check_sanitizer_symbols(frozen_bin)
        if require_sanitizers and not all(sanitizer_symbols.values()):
            raise RuntimeError("built binary does not contain both ASan and UBSan instrumentation")
        binary_record = artifact(frozen_bin)
    elif not libraries:
        raise RuntimeError(f"build produced neither an executable nor static libraries in {search_root}")

    bitcode_info = (
        extract_llvm_bitcode(cc_db_out, output / "module.bc", cc, cxx, timeout=timeout)
        if do_bitcode and system != "cargo"
        else None
    )

    corpus_paths: list[Path] = []
    for raw_seed in spec.get("corpus", []):
        corpus_paths.append(resolve_under(component_root, str(raw_seed), "corpus input"))
    if not corpus_paths:
        default_seed = output / "seeds" / "default.bin"
        default_seed.parent.mkdir(parents=True, exist_ok=True)
        default_seed.write_bytes(b"KRINEON_SEED\n")
        corpus_paths.append(default_seed)

    manifest = {
        "schemaVersion": 1,
        "producer": "krineon-component-freeze",
        "buildSystem": system,
        "createdAt": dt.datetime.now(dt.timezone.utc).isoformat(),
        "name": name,
        "sourceRoot": str(source_root),
        "buildVolume": str(work_build),
        "cacheDir": str(work_cache),
        "compiler": {**artifact(cxx), "version": compiler_version},
        "commands": commands_executed,
        "sanitizers": sanitizer_symbols,
        "binary": binary_record,
        "libraries": libraries,
        "includeDirs": discover_include_dirs(source_root, cc_entries),
        "compileCommands": artifact(cc_db_out),
        "bitcode": bitcode_info,
        "corpus": [artifact(path) for path in corpus_paths],
        "buildStdout": artifact(output / "build.stdout"),
        "buildStderr": artifact(output / "build.stderr"),
    }
    if spec_path is not None:
        manifest["spec"] = artifact(spec_path)
    manifest_file = output / "frozen-component.json"
    write_json(manifest_file, manifest)
    if binary_record is not None:
        register_in_campaign(
            output, output / Path(binary_record["path"]).name, manifest_file, binary_record["sha256"]
        )
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("component", type=Path, help="component.json or project source directory")
    parser.add_argument("output", type=Path, help="empty output directory")
    parser.add_argument("--compiler", help="override compiler path")
    parser.add_argument("--build-system", default="auto", help="auto, single-file, cmake, make, autotools, meson, cargo, custom")
    parser.add_argument("--target", help="optional target binary/library name")
    parser.add_argument("--build-dir", type=Path, help="reusable writable build volume")
    parser.add_argument("--cache-dir", type=Path, help="reusable dependency/compiler cache")
    parser.add_argument("--extract-bitcode", action="store_true", help="emit whole-program module.bc via clang + llvm-link")
    parser.add_argument("--no-require-sanitizers", action="store_true", help="allow uninstrumented release/cargo builds")
    parser.add_argument("--timeout", type=int, default=300)
    args = parser.parse_args(argv)
    try:
        target_arg = args.component.expanduser().resolve()
        if target_arg.is_dir():
            component_root = target_arg
            spec: dict[str, Any] = {
                "name": args.target or target_arg.name,
                "buildSystem": args.build_system,
                "requireSanitizers": not args.no_require_sanitizers,
            }
            if args.target:
                spec["target"] = args.target
            spec_path = None
        else:
            component_root = target_arg.parent
            spec = json.loads(target_arg.read_text(encoding="utf-8"))
            if args.build_system != "auto":
                spec["buildSystem"] = args.build_system
            if args.target:
                spec["target"] = args.target
            if args.no_require_sanitizers:
                spec["requireSanitizers"] = False
            spec_path = target_arg
        build_and_freeze(
            spec,
            component_root,
            args.output.expanduser().resolve(),
            compiler_override=args.compiler,
            build_dir=args.build_dir,
            cache_dir=args.cache_dir,
            extract_bitcode=True if args.extract_bitcode else None,
            timeout=args.timeout,
            spec_path=spec_path,
        )
        print(args.output.expanduser().resolve() / "frozen-component.json")
        return 0
    except (
        OSError,
        KeyError,
        ValueError,
        json.JSONDecodeError,
        RuntimeError,
        subprocess.TimeoutExpired,
    ) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
