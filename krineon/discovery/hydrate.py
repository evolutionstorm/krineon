"""Lockfile-pinned dependency hydration for offline hermetic builds.

Separates one-time, coordinator-owned locked dependency fetching (Cargo, Go,
npm, pip) from offline ProofKernel builds and fuzzing. Never mutates the pinned
target checkout or its lockfiles; stores caches strictly inside the campaign
directory and records a content-addressed `dependency_cache` node in the single
CampaignStore DAG.

Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from krineon.kernel.spec import sha256_file, validate_build_env
from krineon.store import CampaignStore, list_nodes

SUPPORTED_ECOSYSTEMS = ("cargo", "go", "npm", "pip")
_IGNORED_DIRS = frozenset({".git", ".venv", "venv", "node_modules", "__pycache__", "build", "dist", "target", "vendor"})
_CARGO_GIT_DEP_RE = re.compile(r'^\s*source\s*=\s*"git\+', re.MULTILINE)


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def _dir_has_entries(path: Path) -> bool:
    if not path.is_dir():
        return False
    try:
        return any(path.iterdir())
    except OSError:
        return False


def _discover_lockfiles(source_root: Path, max_depth: int = 2) -> list[dict[str, Any]]:
    """Find lockfiles in source_root (up to max_depth) without mutating the tree."""
    root = source_root.expanduser().resolve()
    found: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(root)
        if len(rel.parts) > max_depth + 1:
            continue
        if any(part in _IGNORED_DIRS or part.startswith(".") for part in rel.parts[:-1]):
            continue

        name = path.name
        parent = path.parent
        rel_str = rel.as_posix()

        if name == "Cargo.lock" and (parent / "Cargo.toml").is_file():
            key = ("cargo", rel_str)
            if key not in seen:
                seen.add(key)
                text = path.read_text(encoding="utf-8", errors="replace")
                found.append(
                    {
                        "ecosystem": "cargo",
                        "lockfile": rel_str,
                        "lockfileAbs": str(path),
                        "manifestAbs": str(parent / "Cargo.toml"),
                        "manifestDir": str(parent),
                        "lockfileSha256": sha256_file(path),
                        "gitDependencyCount": len(_CARGO_GIT_DEP_RE.findall(text)),
                    }
                )
        elif name == "go.sum" and (parent / "go.mod").is_file():
            key = ("go", rel_str)
            if key not in seen:
                seen.add(key)
                found.append(
                    {
                        "ecosystem": "go",
                        "lockfile": rel_str,
                        "lockfileAbs": str(path),
                        "manifestAbs": str(parent / "go.mod"),
                        "manifestDir": str(parent),
                        "lockfileSha256": sha256_file(path),
                    }
                )
        elif name in {"package-lock.json", "npm-shrinkwrap.json"} and (parent / "package.json").is_file():
            key = ("npm", rel_str)
            if key not in seen:
                seen.add(key)
                found.append(
                    {
                        "ecosystem": "npm",
                        "lockfile": rel_str,
                        "lockfileAbs": str(path),
                        "manifestAbs": str(parent / "package.json"),
                        "manifestDir": str(parent),
                        "lockfileSha256": sha256_file(path),
                    }
                )
        elif name == "requirements.txt":
            key = ("pip", rel_str)
            if key not in seen:
                seen.add(key)
                found.append(
                    {
                        "ecosystem": "pip",
                        "lockfile": rel_str,
                        "lockfileAbs": str(path),
                        "manifestAbs": str(path),
                        "manifestDir": str(parent),
                        "lockfileSha256": sha256_file(path),
                    }
                )
    return found


def plan_dependency_hydration(
    source_root: Path,
    campaign_root: Path,
    *,
    ecosystems: list[str] | None = None,
    mode: str = "fetch",
    cache_dir: Path | None = None,
) -> dict[str, Any]:
    """Build a read-only, offline hydration plan with exact locked fetch commands and buildEnv."""
    if mode not in {"fetch", "vendor"}:
        raise ValueError(f"unsupported hydration mode {mode!r}; expected 'fetch' or 'vendor'")
    root = source_root.expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"source directory does not exist: {root}")
    deps_root = (cache_dir or (campaign_root.expanduser().resolve() / "deps")).expanduser().resolve()

    allowed_eco = (
        {e.strip().lower() for e in ecosystems if e.strip()}
        if ecosystems
        else set(SUPPORTED_ECOSYSTEMS)
    )
    unknown = sorted(allowed_eco - set(SUPPORTED_ECOSYSTEMS))
    if unknown:
        raise ValueError(f"unsupported ecosystems: {unknown}; supported: {list(SUPPORTED_ECOSYSTEMS)}")

    discovered = [
        item for item in _discover_lockfiles(root) if item["ecosystem"] in allowed_eco
    ]

    steps: list[dict[str, Any]] = []
    build_env: dict[str, str] = {}

    for item in discovered:
        eco = item["ecosystem"]
        slug = hashlib.sha256(item["lockfile"].encode("utf-8")).hexdigest()[:10]

        if eco == "cargo":
            cargo_home = deps_root / "cargo-home"
            tool = shutil.which("cargo") or "cargo"
            if mode == "vendor":
                vendor_dir = deps_root / f"cargo-vendor-{slug}"
                vendor_cfg = deps_root / f"cargo-vendor-{slug}.toml"
                cmd = [
                    tool,
                    "vendor",
                    "--locked",
                    "--manifest-path",
                    item["manifestAbs"],
                    str(vendor_dir),
                ]
                step_env = {"CARGO_HOME": str(cargo_home)}
                cache_path = vendor_dir
            else:
                vendor_cfg = None
                cmd = [
                    tool,
                    "fetch",
                    "--locked",
                    "--manifest-path",
                    item["manifestAbs"],
                ]
                step_env = {"CARGO_HOME": str(cargo_home)}
                cache_path = cargo_home
            build_env["CARGO_HOME"] = str(cargo_home)
            build_env["CARGO_NET_OFFLINE"] = "true"
            build_env["CARGO_TARGET_DIR"] = "{out}/cargo-target"
            steps.append(
                {
                    "ecosystem": "cargo",
                    "mode": mode,
                    "lockfile": item["lockfile"],
                    "lockfileAbs": item["lockfileAbs"],
                    "lockfileSha256": item["lockfileSha256"],
                    "gitDependencyCount": item.get("gitDependencyCount", 0),
                    "toolAvailable": bool(shutil.which("cargo")),
                    "command": cmd,
                    "cwd": item["manifestDir"],
                    "env": step_env,
                    "cachePath": str(cache_path),
                    "vendorConfigPath": str(vendor_cfg) if vendor_cfg else None,
                    "alreadyHydrated": _dir_has_entries(cache_path),
                }
            )
        elif eco == "go":
            go_mod_cache = deps_root / "go-mod-cache"
            go_build_cache = deps_root / "go-build-cache"
            tool = shutil.which("go") or "go"
            cmd = [tool, "mod", "download"]
            step_env = {
                "GOMODCACHE": str(go_mod_cache),
                "GOCACHE": str(go_build_cache),
            }
            build_env["GOMODCACHE"] = str(go_mod_cache)
            build_env["GOCACHE"] = str(go_build_cache)
            build_env["GOPROXY"] = "off"
            steps.append(
                {
                    "ecosystem": "go",
                    "mode": mode,
                    "lockfile": item["lockfile"],
                    "lockfileAbs": item["lockfileAbs"],
                    "lockfileSha256": item["lockfileSha256"],
                    "toolAvailable": bool(shutil.which("go")),
                    "command": cmd,
                    "cwd": item["manifestDir"],
                    "env": step_env,
                    "cachePath": str(go_mod_cache),
                    "alreadyHydrated": _dir_has_entries(go_mod_cache),
                }
            )
        elif eco == "npm":
            npm_cache = deps_root / "npm-cache"
            stage_dir = deps_root / "npm-stage" / slug
            tool = shutil.which("npm") or "npm"
            cmd = [tool, "ci", "--ignore-scripts", "--cache", str(npm_cache)]
            step_env = {"NPM_CONFIG_CACHE": str(npm_cache)}
            build_env["NPM_CONFIG_CACHE"] = str(npm_cache)
            build_env["NPM_CONFIG_OFFLINE"] = "true"
            steps.append(
                {
                    "ecosystem": "npm",
                    "mode": mode,
                    "lockfile": item["lockfile"],
                    "lockfileAbs": item["lockfileAbs"],
                    "manifestAbs": item["manifestAbs"],
                    "lockfileSha256": item["lockfileSha256"],
                    "toolAvailable": bool(shutil.which("npm")),
                    "command": cmd,
                    "cwd": str(stage_dir),
                    "stageDir": str(stage_dir),
                    "env": step_env,
                    "cachePath": str(npm_cache),
                    "alreadyHydrated": _dir_has_entries(npm_cache),
                }
            )
        elif eco == "pip":
            wheelhouse = deps_root / "pip-wheelhouse"
            pip_bin = shutil.which("pip3") or shutil.which("pip") or "pip3"
            cmd = [
                pip_bin,
                "download",
                "--only-binary=:all:",
                "--dest",
                str(wheelhouse),
                "-r",
                item["lockfileAbs"],
            ]
            build_env["PIP_FIND_LINKS"] = str(wheelhouse)
            build_env["PIP_NO_INDEX"] = "1"
            steps.append(
                {
                    "ecosystem": "pip",
                    "mode": mode,
                    "lockfile": item["lockfile"],
                    "lockfileAbs": item["lockfileAbs"],
                    "lockfileSha256": item["lockfileSha256"],
                    "toolAvailable": bool(shutil.which("pip3") or shutil.which("pip")),
                    "command": cmd,
                    "cwd": item["manifestDir"],
                    "env": {},
                    "cachePath": str(wheelhouse),
                    "alreadyHydrated": _dir_has_entries(wheelhouse),
                }
            )

    validated_env = validate_build_env(build_env)
    return {
        "schemaVersion": 1,
        "source": str(root),
        "depsRoot": str(deps_root),
        "mode": mode,
        "applied": False,
        "detectedEcosystems": sorted({s["ecosystem"] for s in steps}),
        "stepCount": len(steps),
        "steps": steps,
        "recommendedBuildEnv": validated_env,
        "nextStep": (
            "Run this single command with --apply outside the offline build sandbox "
            "(never chained with builds or fuzzing), then pass --use-hydrated-env "
            "or metadata.buildEnv to register-target for hermetic offline builds."
            if steps
            else "No supported lockfiles (Cargo.lock, go.sum, package-lock.json, requirements.txt) found."
        ),
    }


def hydrate_dependencies(
    store: CampaignStore,
    source_root: Path,
    *,
    ecosystems: list[str] | None = None,
    mode: str = "fetch",
    cache_dir: Path | None = None,
    apply: bool = False,
    timeout_seconds: int = 300,
) -> dict[str, Any]:
    """Preview (default) or execute locked dependency hydration into the campaign cache."""
    plan = plan_dependency_hydration(
        source_root,
        store.root,
        ecosystems=ecosystems,
        mode=mode,
        cache_dir=cache_dir,
    )
    if not apply:
        return plan

    steps = plan["steps"]
    results: list[dict[str, Any]] = []
    all_ok = True

    for step in steps:
        lock_path = Path(step["lockfileAbs"])
        before_sha = sha256_file(lock_path)
        cache_path = Path(step["cachePath"])
        cache_path.mkdir(parents=True, exist_ok=True)

        if not step["toolAvailable"]:
            all_ok = False
            results.append(
                {
                    "ecosystem": step["ecosystem"],
                    "lockfile": step["lockfile"],
                    "ok": False,
                    "exitCode": 127,
                    "error": f"required tool not found on PATH: {step['command'][0]}",
                }
            )
            continue

        # For npm, stage ONLY package.json + lockfile inside campaign deps to avoid touching source_root
        stage_dir: Path | None = None
        if step["ecosystem"] == "npm":
            stage_dir = Path(step["stageDir"])
            if stage_dir.exists():
                shutil.rmtree(stage_dir)
            stage_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(step["manifestAbs"], stage_dir / "package.json")
            shutil.copy2(lock_path, stage_dir / lock_path.name)

        run_env = dict(os.environ)
        run_env.update(step["env"])
        # Ensure hydration itself is allowed to fetch even if caller exported offline flags
        run_env.pop("CARGO_NET_OFFLINE", None)
        run_env.pop("NPM_CONFIG_OFFLINE", None)
        run_env.pop("PIP_NO_INDEX", None)
        if run_env.get("GOPROXY") == "off":
            run_env.pop("GOPROXY", None)

        try:
            proc = subprocess.run(
                step["command"],
                cwd=step["cwd"],
                env=run_env,
                capture_output=True,
                text=True,
                check=False,
                shell=False,
                timeout=max(10, int(timeout_seconds)),
            )
            rc = proc.returncode
            stderr_tail = (proc.stderr or "")[-1000:].strip()
            if rc == 0 and step.get("vendorConfigPath"):
                Path(step["vendorConfigPath"]).write_text(proc.stdout, encoding="utf-8")
        except (OSError, subprocess.TimeoutExpired) as exc:
            rc = -1
            stderr_tail = str(exc)
        finally:
            if stage_dir is not None and stage_dir.exists():
                shutil.rmtree(stage_dir, ignore_errors=True)

        after_sha = sha256_file(lock_path)
        if after_sha != before_sha:
            raise RuntimeError(
                f"lockfile mutated during hydration ({step['lockfile']}): "
                f"expected {before_sha}, got {after_sha}"
            )

        step_ok = rc == 0
        if not step_ok:
            all_ok = False
        results.append(
            {
                "ecosystem": step["ecosystem"],
                "lockfile": step["lockfile"],
                "lockfileSha256": after_sha,
                "cachePath": step["cachePath"],
                "vendorConfigPath": step.get("vendorConfigPath"),
                "ok": step_ok,
                "exitCode": rc,
                "error": "" if step_ok else stderr_tail,
            }
        )

    record = {
        "schemaVersion": 1,
        "source": plan["source"],
        "depsRoot": plan["depsRoot"],
        "mode": mode,
        "applied": True,
        "ok": all_ok,
        "hydratedAt": _utc_now(),
        "buildEnv": plan["recommendedBuildEnv"] if all_ok else {},
        "recommendedBuildEnv": plan["recommendedBuildEnv"],
        "results": results,
    }
    blob_sha = store.put_blob(
        json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8"),
        media_type="application/json",
    )
    node_id = f"DEPSCACHE-{blob_sha[:16]}"
    if all_ok and results:
        store.upsert_node(
            node_id,
            "dependency_cache",
            fingerprint=blob_sha,
            payload={
                "source": plan["source"],
                "mode": mode,
                "ecosystems": plan["detectedEcosystems"],
                "buildEnv": plan["recommendedBuildEnv"],
                "lockfiles": [
                    {"lockfile": r["lockfile"], "sha256": r["lockfileSha256"]}
                    for r in results
                ],
                "hydratedAt": record["hydratedAt"],
            },
            blob_sha256=blob_sha,
        )
    record["nodeId"] = node_id if (all_ok and results) else None
    record["blobSha256"] = blob_sha
    return record


def load_hydrated_build_env(store: CampaignStore) -> dict[str, str]:
    """Load merged allowlisted buildEnv from hydrated `dependency_cache` DAG nodes."""
    merged: dict[str, str] = {}
    for node in list_nodes(store.conn, kind="dependency_cache"):
        payload = node.get("payload") or {}
        raw_env = payload.get("buildEnv")
        if isinstance(raw_env, dict):
            merged.update(validate_build_env(raw_env))
    return merged
