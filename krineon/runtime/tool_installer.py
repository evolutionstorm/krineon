#!/usr/bin/env python3
"""Plan, install, and verify Krineon helper tools across OS package managers and language ecosystems.

Defaults to a non-mutating dry-run plan (previewing missing tools and exact
commands). Pass ``--apply`` to execute installation steps, write an executable
PATH helper (``env.sh``), and re-run ``tool_probe.py`` to verify newly
available capabilities.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

PROJECT = Path(__file__).resolve().parents[2]
if str(PROJECT / "scripts") not in sys.path:
    sys.path.insert(0, str(PROJECT / "scripts"))

from tool_probe import build_inventory


TIERS = ("core", "python", "static", "web", "kernel", "rust", "all")

# Pinned default release versions for standalone bundles (overridable via env vars)
DEFAULT_VERSIONS = {
    "joern": os.environ.get("KRINEON_JOERN_VERSION", "v4.0.180"),
    "codeql": os.environ.get("KRINEON_CODEQL_VERSION", "v2.19.4"),
    "infer": os.environ.get("KRINEON_INFER_VERSION", "v1.2.0"),
    "opengrep": os.environ.get("KRINEON_OPENGREP_VERSION", "v1.0.0-alpha.12"),
}


@dataclass(frozen=True)
class ToolSpec:
    id: str
    tier: str
    description: str
    probe_commands: tuple[str, ...] = ()
    probe_python_modules: tuple[str, ...] = ()
    method: str = "system"  # system | python-venv | pipx | npm | go | cargo | pysa-venv | release-bundle | manual
    apt: tuple[str, ...] = ()
    dnf: tuple[str, ...] = ()
    pacman: tuple[str, ...] = ()
    brew: tuple[str, ...] = ()
    brew_cask: tuple[str, ...] = ()
    pip_packages: tuple[str, ...] = ()
    pipx_package: str = ""
    npm_package: str = ""
    go_package: str = ""
    cargo_package: str = ""
    platforms: tuple[str, ...] = ("Linux", "Darwin")
    manual_hint: str = ""


TOOL_CATALOG: tuple[ToolSpec, ...] = (
    # ---- CORE TIER (base build, sanitizers, fuzzing, debuggers, SMT, Cppcheck, ripgrep) ----
    ToolSpec(
        id="base-build",
        tier="core",
        description="Core build utilities (git, openssl, curl, jq, cmake, ninja, binutils)",
        probe_commands=("readelf", "objdump", "nm", "ninja"),
        method="system",
        apt=("git", "openssl", "python3", "python3-venv", "python3-pip", "pipx", "curl", "unzip", "zip", "jq", "build-essential", "cmake", "ninja-build", "binutils"),
        dnf=("git", "openssl", "python3", "python3-pip", "pipx", "curl", "unzip", "zip", "jq", "gcc", "gcc-c++", "make", "cmake", "ninja-build", "binutils"),
        pacman=("git", "openssl", "python", "python-pip", "python-pipx", "curl", "unzip", "zip", "jq", "base-devel", "cmake", "ninja", "binutils"),
        brew=("git", "openssl", "python", "jq", "cmake", "ninja", "pipx"),
    ),
    ToolSpec(
        id="ripgrep",
        tier="core",
        description="Fast source and artifact search (rg)",
        probe_commands=("ripgrep",),
        method="system",
        apt=("ripgrep",),
        dnf=("ripgrep",),
        pacman=("ripgrep",),
        brew=("ripgrep",),
    ),
    ToolSpec(
        id="clang-llvm",
        tier="core",
        description="Clang/LLVM toolchain (ASan, UBSan, libFuzzer, llvm-cov, llvm-profdata, llvm-symbolizer)",
        probe_commands=("clang", "llvm-cov", "llvm-profdata", "llvm-symbolizer"),
        method="system",
        apt=("clang", "llvm"),
        dnf=("clang", "llvm"),
        pacman=("clang", "llvm"),
        brew=("llvm",),
    ),
    ToolSpec(
        id="debuggers",
        tier="core",
        description="Native debuggers for crash and primitive verification (gdb, lldb)",
        probe_commands=("gdb", "lldb"),
        method="system",
        apt=("gdb", "lldb"),
        dnf=("gdb", "lldb"),
        pacman=("gdb", "lldb"),
        brew=("lldb",),
    ),
    ToolSpec(
        id="cppcheck",
        tier="core",
        description="Static C/C++ memory, lifetime, and bounds analyzer",
        probe_commands=("cppcheck",),
        method="system",
        apt=("cppcheck",),
        dnf=("cppcheck",),
        pacman=("cppcheck",),
        brew=("cppcheck",),
    ),
    ToolSpec(
        id="z3",
        tier="core",
        description="Z3 SMT solver CLI for source-bound constraint and barrier solving",
        probe_commands=("z3",),
        method="system",
        apt=("z3",),
        dnf=("z3",),
        pacman=("z3",),
        brew=("z3",),
    ),
    ToolSpec(
        id="aflpp",
        tier="core",
        description="AFL++ coverage-guided fuzzer (afl-fuzz, afl-showmap)",
        probe_commands=("afl-fuzz", "afl-showmap"),
        method="system",
        apt=("afl++",),
        pacman=("afl++",),
        brew=("afl++",),
        manual_hint="Build AFL++ from https://github.com/AFLplusplus/AFLplusplus if unavailable in distro repos.",
    ),
    ToolSpec(
        id="node-and-go",
        tier="core",
        description="Node.js/npm and Go toolchains for JS/web and Go analyzers",
        probe_commands=("node", "go"),
        method="system",
        apt=("nodejs", "npm", "golang-go"),
        dnf=("nodejs", "npm", "golang"),
        pacman=("nodejs", "npm", "go"),
        brew=("node", "go"),
    ),
    # ---- PYTHON TIER (Krineon Python venv with AST & solver modules) ----
    ToolSpec(
        id="python-modules",
        tier="python",
        description="Python environment modules (PyYAML, tree-sitter, tree-sitter-language-pack, z3-solver)",
        probe_python_modules=("tree_sitter", "tree_sitter_language_pack", "z3"),
        method="python-venv",
        pip_packages=("PyYAML", "tree-sitter", "tree-sitter-language-pack", "z3-solver"),
    ),
    # ---- STATIC TIER (deep source & interprocedural analyzers) ----
    ToolSpec(
        id="tree-sitter-cli",
        tier="static",
        description="Tree-sitter standalone CLI",
        probe_commands=("tree-sitter",),
        method="npm",
        npm_package="tree-sitter-cli",
    ),
    ToolSpec(
        id="trailmark",
        tier="static",
        description="Single-revision structure and entrypoint analyzer",
        probe_commands=("trailmark",),
        method="pipx",
        pipx_package="trailmark",
    ),
    ToolSpec(
        id="semgrep",
        tier="static",
        description="Structural pattern matching and taint rules engine",
        probe_commands=("semgrep",),
        method="pipx",
        pipx_package="semgrep",
    ),
    ToolSpec(
        id="go-callgraph",
        tier="static",
        description="Go SSA-backed call graph analyzer (golang.org/x/tools/cmd/callgraph)",
        probe_commands=("callgraph",),
        method="go",
        go_package="golang.org/x/tools/cmd/callgraph@latest",
    ),
    ToolSpec(
        id="pysa",
        tier="static",
        description="Python interprocedural taint analyzer (pyre-check + fb-sapp)",
        probe_commands=("pyre",),
        method="pysa-venv",
        pip_packages=("pyre-check", "fb-sapp"),
    ),
    ToolSpec(
        id="joern",
        tier="static",
        description="Code Property Graph platform (joern, joern-parse, joern-scan)",
        probe_commands=("joern", "joern-parse"),
        method="release-bundle",
    ),
    ToolSpec(
        id="codeql",
        tier="static",
        description="CodeQL CLI for cross-file SARIF dataflow queries",
        probe_commands=("codeql",),
        method="release-bundle",
    ),
    ToolSpec(
        id="infer",
        tier="static",
        description="Meta Infer Pulse ownership, lifetime, and memory-safety analyzer",
        probe_commands=("infer",),
        method="release-bundle",
        brew=("infer",),
    ),
    ToolSpec(
        id="opengrep",
        tier="static",
        description="OpenGrep standalone structural scanner",
        probe_commands=("opengrep",),
        method="release-bundle",
    ),
    # ---- WEB TIER ----
    ToolSpec(
        id="nuclei",
        tier="web",
        description="ProjectDiscovery Nuclei bounded template scanner",
        probe_commands=("nuclei",),
        method="go",
        go_package="github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
    ),
    ToolSpec(
        id="ffuf",
        tier="web",
        description="Bounded HTTP content discovery adapter (ffuf)",
        probe_commands=("ffuf",),
        method="go",
        go_package="github.com/ffuf/ffuf/v2@latest",
    ),
    ToolSpec(
        id="playwright",
        tier="web",
        description="Optional Playwright browser automation module",
        probe_python_modules=("playwright",),
        method="python-venv",
        pip_packages=("playwright",),
    ),
    ToolSpec(
        id="chromium",
        tier="web",
        description="Sandboxed Chromium browser for CDP owned-page replay",
        probe_commands=("chromium", "google-chrome"),
        method="system",
        apt=("chromium",),
        dnf=("chromium",),
        pacman=("chromium",),
        brew_cask=("chromium",),
    ),
    # ---- KERNEL TIER (Linux QEMU/KVM + eBPF observers) ----
    ToolSpec(
        id="qemu-kvm",
        tier="kernel",
        description="QEMU/KVM disposable overlay VM runner (qemu-system-x86_64, qemu-img)",
        probe_commands=("qemu-system-x86_64", "qemu-img"),
        method="system",
        apt=("qemu-system-x86", "qemu-utils"),
        dnf=("qemu-system-x86", "qemu-img"),
        pacman=("qemu-full",),
        platforms=("Linux",),
    ),
    ToolSpec(
        id="kernel-observers",
        tier="kernel",
        description="Host kernel trace observers (bpftrace, trace-cmd)",
        probe_commands=("bpftrace", "trace-cmd"),
        method="system",
        apt=("bpftrace", "trace-cmd"),
        dnf=("bpftrace", "trace-cmd"),
        pacman=("bpftrace", "trace-cmd"),
        platforms=("Linux",),
    ),
    # ---- RUST TIER ----
    ToolSpec(
        id="cargo-fuzz",
        tier="rust",
        description="Rust libFuzzer harness runner (cargo-fuzz)",
        probe_commands=("cargo-fuzz",),
        method="cargo",
        cargo_package="cargo-fuzz",
    ),
)

CATALOG_BY_ID: dict[str, ToolSpec] = {spec.id: spec for spec in TOOL_CATALOG}


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def detect_package_manager(system_name: str | None = None) -> str | None:
    sys_name = system_name or platform.system()
    if sys_name == "Darwin":
        return "brew" if shutil.which("brew") else None
    for candidate in ("apt-get", "dnf", "pacman"):
        if shutil.which(candidate):
            return candidate
    return None


def _is_tool_present(
    spec: ToolSpec,
    inventory: dict[str, Any],
    venv_python: Path | None,
    *,
    allow_live_which: bool = True,
) -> bool:
    cmds = inventory.get("commands") or {}
    py_mods = inventory.get("pythonModules") or {}
    if spec.probe_commands:
        if spec.id == "chromium":
            if any((cmds.get(c) or {}).get("available") is True for c in spec.probe_commands):
                return True
            return False
        if spec.id == "debuggers":
            # Either gdb or lldb satisfies native debugger support on Linux/macOS
            if any((cmds.get(c) or {}).get("available") is True for c in spec.probe_commands):
                return True
            return False
        for cmd in spec.probe_commands:
            if cmd in cmds:
                if (cmds.get(cmd) or {}).get("available") is not True:
                    return False
            elif allow_live_which:
                if shutil.which(cmd) is None:
                    return False
            else:
                return False
    if spec.probe_python_modules:
        # Check current interpreter OR target Krineon venv
        current_ok = all((py_mods.get(m) or {}).get("available") is True for m in spec.probe_python_modules)
        if current_ok:
            return True
        if venv_python and venv_python.is_file():
            check_expr = " and ".join(
                f"importlib.util.find_spec({m!r}) is not None" for m in spec.probe_python_modules
            )
            res = subprocess.run(
                [str(venv_python), "-c", f"import importlib.util, sys; sys.exit(0 if ({check_expr}) else 1)"],
                capture_output=True,
                check=False,
                timeout=10,
            )
            return res.returncode == 0
        return False
    return True


def _sudo_prefix(use_sudo: bool) -> list[str]:
    if not use_sudo:
        return []
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return []
    return ["sudo"] if shutil.which("sudo") else []


def _release_bundle_url(tool_id: str, sys_name: str, machine: str) -> tuple[str, str] | None:
    arch = machine.lower()
    is_arm = arch in {"arm64", "aarch64"}
    if tool_id == "joern":
        ver = DEFAULT_VERSIONS["joern"]
        return (
            f"https://github.com/joernio/joern/releases/download/{ver}/joern-cli.zip",
            "zip",
        )
    if tool_id == "codeql":
        ver = DEFAULT_VERSIONS["codeql"]
        plat = "osx64" if sys_name == "Darwin" else "linux64"
        return (
            f"https://github.com/github/codeql-cli-binaries/releases/download/{ver}/codeql-{plat}.zip",
            "zip",
        )
    if tool_id == "infer" and sys_name == "Linux":
        ver = DEFAULT_VERSIONS["infer"]
        arch_tag = "aarch64" if is_arm else "x86_64"
        return (
            f"https://github.com/facebook/infer/releases/download/{ver}/infer-linux-{arch_tag}-{ver}.tar.xz",
            "tar.xz",
        )
    if tool_id == "opengrep":
        ver = DEFAULT_VERSIONS["opengrep"]
        if sys_name == "Darwin":
            asset = "opengrep_osx_arm64" if is_arm else "opengrep_osx_x86"
        else:
            asset = "opengrep_manylinux_aarch64" if is_arm else "opengrep_manylinux_x86"
        return (
            f"https://github.com/opengrep/opengrep/releases/download/{ver}/{asset}",
            "binary",
        )
    return None


def _select_specs(
    *,
    tiers: list[str] | None,
    tools: list[str] | None,
    sys_name: str,
) -> list[ToolSpec]:
    if tools:
        unknown = [t for t in tools if t not in CATALOG_BY_ID]
        if unknown:
            raise RuntimeError(f"unknown tool(s): {', '.join(unknown)}. Valid tools: {', '.join(sorted(CATALOG_BY_ID))}")
        chosen = [CATALOG_BY_ID[t] for t in tools]
    else:
        requested = set(tiers or ["core", "python"])
        if "all" in requested:
            requested = {"core", "python", "static", "web", "kernel", "rust"}
        chosen = [spec for spec in TOOL_CATALOG if spec.tier in requested]
    return [spec for spec in chosen if sys_name in spec.platforms]


def build_install_plan(
    *,
    tiers: list[str] | None = None,
    tools: list[str] | None = None,
    venv_dir: Path | None = None,
    tools_dir: Path | None = None,
    use_sudo: bool = True,
    force: bool = False,
    system_name: str | None = None,
    machine_name: str | None = None,
    package_manager: str | None = None,
    inventory: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute a deterministic, reviewable installation plan without mutating the system."""
    sys_name = system_name or platform.system()
    machine = machine_name or platform.machine()
    pkg_mgr = package_manager if package_manager is not None else detect_package_manager(sys_name)
    live_probe = inventory is None
    inv = build_inventory() if live_probe else inventory
    resolved_venv = (venv_dir or (PROJECT / ".venv")).expanduser().resolve()
    resolved_tools_dir = (tools_dir or (Path.home() / ".local" / "share" / "krineon" / "tools")).expanduser().resolve()
    venv_python = resolved_venv / "bin" / "python"
    bin_dir = resolved_tools_dir / "bin"

    specs = _select_specs(tiers=tiers, tools=tools, sys_name=sys_name)
    sudo = _sudo_prefix(use_sudo and sys_name == "Linux")

    system_pkgs: list[str] = []
    brew_casks: list[str] = []
    system_tool_ids: list[str] = []
    venv_pip_pkgs: list[str] = []
    venv_tool_ids: list[str] = []
    steps: list[dict[str, Any]] = []
    already_installed: list[dict[str, Any]] = []
    manual_notes: list[dict[str, Any]] = []

    for spec in specs:
        present = (not force) and _is_tool_present(spec, inv, venv_python, allow_live_which=live_probe)
        if present:
            already_installed.append({"id": spec.id, "tier": spec.tier, "description": spec.description})
            continue

        # macOS homebrew handles `infer` natively
        if spec.id == "infer" and pkg_mgr == "brew" and spec.brew:
            system_pkgs.extend(spec.brew)
            system_tool_ids.append(spec.id)
            continue

        if spec.method == "system":
            pkgs: tuple[str, ...] = ()
            if pkg_mgr == "apt-get":
                pkgs = spec.apt
            elif pkg_mgr == "dnf":
                pkgs = spec.dnf
            elif pkg_mgr == "pacman":
                pkgs = spec.pacman
            elif pkg_mgr == "brew":
                pkgs = spec.brew
                brew_casks.extend(spec.brew_cask)
            if pkgs or (pkg_mgr == "brew" and spec.brew_cask):
                system_pkgs.extend(pkgs)
                system_tool_ids.append(spec.id)
            else:
                manual_notes.append({
                    "id": spec.id,
                    "tier": spec.tier,
                    "reason": f"no package mapping for package manager {pkg_mgr or 'none'}",
                    "hint": spec.manual_hint or f"Install {spec.id} manually for {sys_name}.",
                })
        elif spec.method == "python-venv":
            venv_pip_pkgs.extend(spec.pip_packages)
            venv_tool_ids.append(spec.id)
        elif spec.method == "pipx":
            if shutil.which("pipx"):
                cmd = ["pipx", "install", "--force", spec.pipx_package] if force else ["pipx", "install", spec.pipx_package]
            else:
                cmd = [str(venv_python), "-m", "pip", "install", spec.pipx_package]
            steps.append({
                "id": spec.id,
                "tier": spec.tier,
                "kind": "command",
                "description": spec.description,
                "command": cmd,
            })
        elif spec.method == "npm":
            npm_prefix = resolved_tools_dir / "npm"
            steps.append({
                "id": spec.id,
                "tier": spec.tier,
                "kind": "command",
                "description": spec.description,
                "command": ["npm", "install", "--prefix", str(npm_prefix), spec.npm_package],
                "postLinkBin": str(npm_prefix / "node_modules" / ".bin"),
            })
        elif spec.method == "go":
            steps.append({
                "id": spec.id,
                "tier": spec.tier,
                "kind": "command",
                "description": spec.description,
                "command": ["go", "install", spec.go_package],
                "env": {"GOBIN": str(bin_dir)},
            })
        elif spec.method == "cargo":
            steps.append({
                "id": spec.id,
                "tier": spec.tier,
                "kind": "command",
                "description": spec.description,
                "command": ["cargo", "install", spec.cargo_package],
            })
        elif spec.method == "pysa-venv":
            pysa_venv = resolved_tools_dir / "pysa-venv"
            pysa_py = pysa_venv / "bin" / "python"
            steps.append({
                "id": spec.id,
                "tier": spec.tier,
                "kind": "pysa-venv",
                "description": spec.description,
                "venvDir": str(pysa_venv),
                "packages": list(spec.pip_packages),
                "commands": [
                    [sys.executable, "-m", "venv", str(pysa_venv)],
                    [str(pysa_py), "-m", "pip", "install", "--upgrade", "pip", "setuptools", "wheel"],
                    [str(pysa_py), "-m", "pip", "install", *spec.pip_packages],
                ],
                "symlinkFrom": str(pysa_venv / "bin" / "pyre"),
                "symlinkTo": str(bin_dir / "pyre"),
            })
        elif spec.method == "release-bundle":
            bundle = _release_bundle_url(spec.id, sys_name, machine)
            if bundle is None:
                manual_notes.append({
                    "id": spec.id,
                    "tier": spec.tier,
                    "reason": f"no prebuilt release URL for {sys_name}/{machine}",
                    "hint": f"See references/install-tools.md for building {spec.id} on {sys_name}/{machine}.",
                })
            else:
                url, archive_kind = bundle
                steps.append({
                    "id": spec.id,
                    "tier": spec.tier,
                    "kind": "release-bundle",
                    "description": spec.description,
                    "url": url,
                    "archiveKind": archive_kind,
                    "installDir": str(resolved_tools_dir / spec.id),
                    "binDir": str(bin_dir),
                    "sha256Env": f"KRINEON_{spec.id.upper().replace('-', '_')}_SHA256",
                })

    # Prepend batched system package install and Python venv setup in dependency order
    ordered_steps: list[dict[str, Any]] = []
    dedup_pkgs = list(dict.fromkeys(system_pkgs))
    dedup_casks = list(dict.fromkeys(brew_casks))
    if dedup_pkgs:
        if pkg_mgr == "apt-get":
            ordered_steps.append({
                "id": "system-apt-update",
                "tier": "core",
                "kind": "command",
                "description": "Refresh APT package index",
                "command": [*sudo, "apt-get", "update"],
                "env": {"DEBIAN_FRONTEND": "noninteractive"},
            })
            ordered_steps.append({
                "id": "system-packages",
                "tier": "core",
                "kind": "command",
                "description": f"Install system helper packages ({', '.join(system_tool_ids)})",
                "command": [*sudo, "apt-get", "install", "-y", *dedup_pkgs],
                "env": {"DEBIAN_FRONTEND": "noninteractive"},
            })
        elif pkg_mgr == "dnf":
            ordered_steps.append({
                "id": "system-packages",
                "tier": "core",
                "kind": "command",
                "description": f"Install system helper packages ({', '.join(system_tool_ids)})",
                "command": [*sudo, "dnf", "install", "-y", *dedup_pkgs],
            })
        elif pkg_mgr == "pacman":
            ordered_steps.append({
                "id": "system-packages",
                "tier": "core",
                "kind": "command",
                "description": f"Install system helper packages ({', '.join(system_tool_ids)})",
                "command": [*sudo, "pacman", "-S", "--needed", "--noconfirm", *dedup_pkgs],
            })
        elif pkg_mgr == "brew":
            ordered_steps.append({
                "id": "system-packages",
                "tier": "core",
                "kind": "command",
                "description": f"Install Homebrew helper packages ({', '.join(system_tool_ids)})",
                "command": ["brew", "install", *dedup_pkgs],
            })
    if dedup_casks and pkg_mgr == "brew":
        ordered_steps.append({
            "id": "system-casks",
            "tier": "web",
            "kind": "command",
            "description": f"Install Homebrew casks ({', '.join(dedup_casks)})",
            "command": ["brew", "install", "--cask", *dedup_casks],
        })

    dedup_pip = list(dict.fromkeys(venv_pip_pkgs))
    if dedup_pip:
        if not venv_python.is_file():
            ordered_steps.append({
                "id": "python-venv-create",
                "tier": "python",
                "kind": "command",
                "description": f"Create Krineon Python virtual environment at {resolved_venv}",
                "command": [sys.executable, "-m", "venv", str(resolved_venv)],
            })
        ordered_steps.append({
            "id": "python-venv-packages",
            "tier": "python",
            "kind": "command",
            "description": f"Install Python helper modules ({', '.join(dedup_pip)})",
            "command": [str(venv_python), "-m", "pip", "install", *dedup_pip],
        })

    ordered_steps.extend(steps)

    return {
        "schemaVersion": 1,
        "producer": "krineon-tool-installer",
        "createdAt": utc_now(),
        "platform": {"system": sys_name, "machine": machine, "packageManager": pkg_mgr},
        "tiersRequested": list(tiers or (["custom"] if tools else ["core", "python"])),
        "venvDir": str(resolved_venv),
        "toolsDir": str(resolved_tools_dir),
        "binDir": str(bin_dir),
        "alreadyInstalled": already_installed,
        "plannedSteps": ordered_steps,
        "manualNotes": manual_notes,
        "pathExport": f'export PATH="{bin_dir}:{resolved_venv / "bin"}:$HOME/.local/bin:$HOME/go/bin:$PATH"',
    }


def render_shell_script(plan: dict[str, Any]) -> str:
    """Render a standalone, reviewable bash installer script from a computed plan."""
    lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        f"# Generated by Krineon tool_installer.py at {plan['createdAt']}",
        f"mkdir -p {shlex.quote(plan['binDir'])}",
        "",
    ]
    for step in plan.get("plannedSteps", []):
        lines.append(f"# [{step['tier']}] {step['description']}")
        kind = step.get("kind")
        if kind == "command":
            env_prefix = " ".join(f"{k}={shlex.quote(str(v))}" for k, v in (step.get("env") or {}).items())
            cmd_str = shlex.join(step["command"])
            lines.append(f"{env_prefix + ' ' if env_prefix else ''}{cmd_str}")
        elif kind == "pysa-venv":
            for cmd in step["commands"]:
                lines.append(shlex.join(cmd))
            lines.append(f"ln -sf {shlex.quote(step['symlinkFrom'])} {shlex.quote(step['symlinkTo'])}")
        elif kind == "release-bundle":
            dest = shlex.quote(step["installDir"])
            url = shlex.quote(step["url"])
            arc = step["archiveKind"]
            digest_env = shlex.quote(step.get("sha256Env") or "KRINEON_BUNDLE_SHA256")
            lines.append(f"mkdir -p {dest}")
            if arc == "zip":
                lines.append(f": \"${{{digest_env}:?set {digest_env} to the reviewed bundle SHA-256}}\"")
                lines.append(f"curl -fsSL {url} -o {dest}/bundle.zip && printf '%s  %s\\n' \"${{{digest_env}}}\" {dest}/bundle.zip | sha256sum -c - && unzip -qo {dest}/bundle.zip -d {dest} && rm -f {dest}/bundle.zip")
            elif arc == "tar.xz":
                lines.append(f": \"${{{digest_env}:?set {digest_env} to the reviewed bundle SHA-256}}\"")
                lines.append(f"curl -fsSL {url} -o {dest}/bundle.tar.xz && printf '%s  %s\\n' \"${{{digest_env}}}\" {dest}/bundle.tar.xz | sha256sum -c - && tar -xJf {dest}/bundle.tar.xz -C {dest} && rm -f {dest}/bundle.tar.xz")
            elif arc == "binary":
                target_bin = shlex.quote(str(Path(plan["binDir"]) / step["id"]))
                lines.append(f": \"${{{digest_env}:?set {digest_env} to the reviewed bundle SHA-256}}\"")
                lines.append(f"curl -fsSL {url} -o {target_bin} && printf '%s  %s\\n' \"${{{digest_env}}}\" {target_bin} | sha256sum -c - && chmod +x {target_bin}")
        lines.append("")
    lines.append("# Activate installed tools in your shell:")
    lines.append(plan["pathExport"])
    lines.append("")
    return "\n".join(lines)


def _link_binaries(search_dir: Path, bin_dir: Path, names: tuple[str, ...]) -> list[str]:
    bin_dir.mkdir(parents=True, exist_ok=True)
    linked: list[str] = []
    for name in names:
        matches = [p for p in sorted(search_dir.rglob(name)) if p.is_file() and os.access(p, os.X_OK)]
        if matches:
            target = bin_dir / name
            if target.exists() or target.is_symlink():
                target.unlink()
            target.symlink_to(matches[0])
            linked.append(str(target))
    return linked


def _install_release_bundle(step: dict[str, Any], timeout: int) -> dict[str, Any]:
    url = str(step["url"])
    arc = str(step["archiveKind"])
    install_dir = Path(step["installDir"])
    bin_dir = Path(step["binDir"])
    install_dir.mkdir(parents=True, exist_ok=True)
    bin_dir.mkdir(parents=True, exist_ok=True)
    expected = str(step.get("expectedSha256") or os.environ.get(str(step.get("sha256Env") or ""), "")).lower()
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise RuntimeError(
            f"release bundle {step['id']} requires a reviewed expectedSha256 or {step.get('sha256Env')}"
        )

    with tempfile.TemporaryDirectory(prefix=f"krineon-dl-{step['id']}-") as tmp:
        dl_path = Path(tmp) / f"payload.{arc}"
        urllib.request.urlretrieve(url, dl_path)
        actual = hashlib.sha256(dl_path.read_bytes()).hexdigest()
        if actual != expected:
            raise RuntimeError(
                f"release bundle SHA-256 mismatch for {step['id']}: expected {expected}, got {actual}"
            )
        if arc == "zip":
            with zipfile.ZipFile(dl_path, "r") as zf:
                for member in zf.infolist():
                    destination = (install_dir / member.filename).resolve()
                    destination.relative_to(install_dir.resolve())
                    mode = member.external_attr >> 16
                    if (mode & 0o170000) == 0o120000:
                        raise RuntimeError("release zip contains a symlink")
                zf.extractall(install_dir)
            # Ensure extracted binaries under bin/ or joern-cli/ are executable
            for cand in install_dir.rglob("*"):
                if cand.is_file() and cand.name in {"joern", "joern-parse", "joern-scan", "codeql"}:
                    cand.chmod(cand.stat().st_mode | 0o755)
        elif arc == "tar.xz":
            with tarfile.open(dl_path, "r:xz") as tf:
                for member in tf.getmembers():
                    destination = (install_dir / member.name).resolve()
                    destination.relative_to(install_dir.resolve())
                    if member.issym() or member.islnk() or member.isdev():
                        raise RuntimeError("release tar contains a link or device entry")
                tf.extractall(install_dir, filter="data")
        elif arc == "binary":
            dest = bin_dir / step["id"]
            shutil.copyfile(dl_path, dest)
            dest.chmod(0o755)
            return {"linked": [str(dest)]}

    bin_map = {
        "joern": ("joern", "joern-parse", "joern-scan"),
        "codeql": ("codeql",),
        "infer": ("infer",),
    }
    linked = _link_binaries(install_dir, bin_dir, bin_map.get(step["id"], (step["id"],)))
    return {"linked": linked}


def execute_install_plan(
    plan: dict[str, Any],
    *,
    timeout_seconds: int = 900,
    fail_fast: bool = False,
    verify: bool = True,
    inventory_out: Path | None = None,
) -> dict[str, Any]:
    """Execute a previously built installation plan and record step outcomes + verification."""
    tools_dir = Path(plan["toolsDir"])
    bin_dir = Path(plan["binDir"])
    venv_dir = Path(plan["venvDir"])
    tools_dir.mkdir(parents=True, exist_ok=True)
    bin_dir.mkdir(parents=True, exist_ok=True)

    # Write reusable env.sh so users can `source ~/.local/share/krineon/tools/env.sh`
    env_sh = tools_dir / "env.sh"
    env_sh.write_text(
        f"# Source this file to put Krineon helper tools on PATH\n{plan['pathExport']}\n",
        encoding="utf-8",
    )

    step_results: list[dict[str, Any]] = []
    base_env = os.environ.copy()
    base_env["PATH"] = f"{bin_dir}:{venv_dir / 'bin'}:{Path.home() / '.local' / 'bin'}:{Path.home() / 'go' / 'bin'}:{base_env.get('PATH', '')}"

    for step in plan.get("plannedSteps", []):
        started = time.monotonic()
        kind = step.get("kind")
        outcome: dict[str, Any] = {
            "id": step["id"],
            "tier": step["tier"],
            "description": step["description"],
        }
        try:
            if kind == "command":
                run_env = {**base_env, **{str(k): str(v) for k, v in (step.get("env") or {}).items()}}
                proc = subprocess.run(
                    step["command"],
                    env=run_env,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=timeout_seconds,
                )
                outcome.update({
                    "status": "completed" if proc.returncode == 0 else "failed",
                    "returnCode": proc.returncode,
                    "command": step["command"],
                    "stdoutTail": proc.stdout[-2000:],
                    "stderrTail": proc.stderr[-2000:],
                })
                if proc.returncode == 0 and step.get("postLinkBin"):
                    post_dir = Path(step["postLinkBin"])
                    if post_dir.is_dir():
                        for exe in post_dir.iterdir():
                            if exe.is_file() or exe.is_symlink():
                                link = bin_dir / exe.name
                                if link.exists() or link.is_symlink():
                                    link.unlink()
                                link.symlink_to(exe.resolve())
            elif kind == "pysa-venv":
                last_rc = 0
                last_err = ""
                for cmd in step["commands"]:
                    proc = subprocess.run(cmd, env=base_env, capture_output=True, text=True, check=False, timeout=timeout_seconds)
                    last_rc = proc.returncode
                    last_err = proc.stderr[-2000:]
                    if last_rc != 0:
                        break
                if last_rc == 0 and Path(step["symlinkFrom"]).exists():
                    dst = Path(step["symlinkTo"])
                    if dst.exists() or dst.is_symlink():
                        dst.unlink()
                    dst.symlink_to(step["symlinkFrom"])
                outcome.update({
                    "status": "completed" if last_rc == 0 else "failed",
                    "returnCode": last_rc,
                    "stderrTail": last_err,
                })
            elif kind == "release-bundle":
                info = _install_release_bundle(step, timeout_seconds)
                outcome.update({"status": "completed", "returnCode": 0, **info})
            else:
                outcome.update({"status": "skipped", "reason": f"unsupported step kind: {kind}"})
        except (OSError, subprocess.TimeoutExpired, urllib.error.URLError, zipfile.BadZipFile, tarfile.TarError) as exc:
            outcome.update({"status": "failed", "error": str(exc)})
        outcome["elapsedSeconds"] = round(time.monotonic() - started, 3)
        step_results.append(outcome)
        if fail_fast and outcome["status"] == "failed":
            break

    verification: dict[str, Any] | None = None
    if verify:
        old_path = os.environ.get("PATH", "")
        try:
            os.environ["PATH"] = base_env["PATH"]
            inv = build_inventory()
            available_cmds = sorted(k for k, v in inv["commands"].items() if v.get("available"))
            missing_cmds = sorted(k for k, v in inv["commands"].items() if not v.get("available"))
            verification = {
                "availableCommands": available_cmds,
                "availableCount": len(available_cmds),
                "missingCount": len(missing_cmds),
                "pythonModules": inv["pythonModules"],
            }
            if inventory_out is not None:
                inventory_out.parent.mkdir(parents=True, exist_ok=True)
                inventory_out.write_text(json.dumps(inv, indent=2) + "\n", encoding="utf-8")
                verification["inventoryPath"] = str(inventory_out)
        finally:
            os.environ["PATH"] = old_path

    failed_count = sum(1 for r in step_results if r["status"] == "failed")
    completed_count = sum(1 for r in step_results if r["status"] == "completed")
    return {
        "schemaVersion": 1,
        "producer": "krineon-tool-installer",
        "executedAt": utc_now(),
        "applied": True,
        "envScript": str(env_sh),
        "pathExport": plan["pathExport"],
        "summary": {
            "alreadyInstalled": len(plan.get("alreadyInstalled", [])),
            "stepsAttempted": len(step_results),
            "stepsCompleted": completed_count,
            "stepsFailed": failed_count,
            "manualItems": len(plan.get("manualNotes", [])),
        },
        "steps": step_results,
        "manualNotes": plan.get("manualNotes", []),
        "verification": verification,
    }


def _print_human_plan(plan: dict[str, Any]) -> None:
    plat = plan["platform"]
    print(f"Krineon Tool Setup Plan ({plat['system']} {plat['machine']}, package manager: {plat['packageManager'] or 'none'})")
    print(f"Tiers: {', '.join(plan['tiersRequested'])}")
    print(f"Venv:  {plan['venvDir']}")
    print(f"Tools: {plan['toolsDir']}")
    print()
    if plan["alreadyInstalled"]:
        print(f"Already installed ({len(plan['alreadyInstalled'])}):")
        for item in plan["alreadyInstalled"]:
            print(f"  [ok] {item['id']:<18} ({item['tier']}) {item['description']}")
        print()
    if plan["plannedSteps"]:
        print(f"Planned install steps ({len(plan['plannedSteps'])}):")
        for idx, step in enumerate(plan["plannedSteps"], 1):
            print(f"  {idx}. [{step['tier']}] {step['id']}: {step['description']}")
            if step.get("command"):
                print(f"     $ {shlex.join(step['command'])}")
            elif step.get("url"):
                print(f"     $ download {step['url']} -> {step['installDir']}")
            elif step.get("commands"):
                for cmd in step["commands"]:
                    print(f"     $ {shlex.join(cmd)}")
        print()
        print("Dry-run only (no changes made). Re-run with --apply to install these helper tools.")
    else:
        print("All requested helper tools are already installed.")
    if plan["manualNotes"]:
        print()
        print("Manual notes:")
        for note in plan["manualNotes"]:
            print(f"  [!] {note['id']}: {note['hint']}")
    print()
    print(f"Shell PATH helper:\n  {plan['pathExport']}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--tier",
        action="append",
        choices=TIERS,
        help="tool tier(s) to install (repeatable; defaults to core + python; use 'all' for full stack)",
    )
    p.add_argument(
        "--tool",
        action="append",
        help=f"specific tool ID(s) to install ({', '.join(sorted(CATALOG_BY_ID))})",
    )
    p.add_argument("--venv", type=Path, help="Python virtual environment directory (default: <krineon>/.venv)")
    p.add_argument("--tools-dir", type=Path, help="directory for standalone tool bundles & shims")
    p.add_argument("--apply", action="store_true", help="actually run the installation steps (default is dry-run preview)")
    p.add_argument("--no-sudo", action="store_true", help="do not prefix Linux system package commands with sudo")
    p.add_argument("--force", action="store_true", help="include tools even if already detected on PATH")
    p.add_argument("--fail-fast", action="store_true", help="stop immediately if any installation step fails")
    p.add_argument("--no-verify", action="store_true", help="skip post-install tool_probe verification")
    p.add_argument("--timeout", type=int, default=900, help="per-step timeout in seconds")
    p.add_argument("--script-out", type=Path, help="write a standalone bash script for the planned steps")
    p.add_argument("--inventory-out", type=Path, help="write post-install tool_probe JSON inventory to this path")
    p.add_argument("--json", action="store_true", help="emit machine-readable JSON output")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        plan = build_install_plan(
            tiers=args.tier,
            tools=args.tool,
            venv_dir=args.venv,
            tools_dir=args.tools_dir,
            use_sudo=not args.no_sudo,
            force=args.force,
        )
        if args.script_out:
            out_path = args.script_out.expanduser().resolve()
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(render_shell_script(plan), encoding="utf-8")
            out_path.chmod(0o755)
            plan["scriptOut"] = str(out_path)

        if not args.apply:
            if args.json:
                print(json.dumps(plan, indent=2))
            else:
                _print_human_plan(plan)
            return 0

        result = execute_install_plan(
            plan,
            timeout_seconds=args.timeout,
            fail_fast=args.fail_fast,
            verify=not args.no_verify,
            inventory_out=args.inventory_out.expanduser().resolve() if args.inventory_out else None,
        )
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            s = result["summary"]
            print(
                f"Krineon tool installation complete: {s['stepsCompleted']}/{s['stepsAttempted']} steps succeeded, "
                f"{s['alreadyInstalled']} already present, {s['stepsFailed']} failed."
            )
            for st in result["steps"]:
                marker = "ok" if st["status"] == "completed" else "FAIL"
                print(f"  [{marker}] {st['id']} ({st['elapsedSeconds']}s)")
                if st["status"] == "failed":
                    err = st.get("error") or st.get("stderrTail") or ""
                    if err:
                        print(f"         {err.strip().splitlines()[-1][:200]}")
            print(f"PATH helper written to: {result['envScript']}")
            print(f"Run: source {result['envScript']}")
        return 0 if result["summary"]["stepsFailed"] == 0 else 1
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
