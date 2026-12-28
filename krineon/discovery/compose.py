"""Compositional Attack-Graph Discovery Pass (`krineon compose`).

Models application routes, deployment/service authority configs (systemd,
reverse proxies, D-Bus, polkit, containers), list-based subprocess argument
positions (option/destination injection without `--`), IPC authority transitions,
file/env writers & privileged consumers, and lifecycle triggers as one graph
persisted into the canonical 4-table DAG store (`store/krineon.db`).

Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import ast
import hashlib
import posixpath
import re
import time
from pathlib import Path
from typing import Any

from krineon.discovery.chains import plan_chains
from krineon.discovery.cleanroom import is_cleanroom_excluded
from krineon.discovery.source_graph import CallGraph, Function, source_functions
from krineon.kernel.exclusions import is_dev_server_only_path
from krineon.store import CampaignStore, list_nodes

_IGNORED_DIRS = frozenset({".git", ".venv", "venv", "node_modules", "__pycache__", "build", "dist", "target"})
_CODE_EXTS = frozenset({".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".rs", ".go", ".c", ".cc", ".cpp", ".sh"})
_CONFIG_EXTS = frozenset({".service", ".socket", ".timer", ".path", ".conf", ".rules", ".yml", ".yaml", ".env", ".ini"})

def _cap(cat: str, flags: tuple[str, ...], caps: tuple[str, ...]) -> dict[str, Any]:
    return {"category": cat, "authorityFlags": flags, "capabilities": caps}


# Curated external utility capability & authority-switch matrix
TOOL_AUTHORITY_CAPABILITIES: dict[str, dict[str, Any]] = {
    "busctl": _cap("ipc-dbus", ("--system", "--address", "--host", "-H", "--machine", "--user"), ("switch-private-to-system-bus", "select-privileged-service", "invoke-privileged-method", "trigger-systemd-lifecycle")),
    "dbus-send": _cap("ipc-dbus", ("--system", "--address", "--dest", "--type", "--session"), ("switch-private-to-system-bus", "select-privileged-service", "invoke-privileged-method")),
    "gdbus": _cap("ipc-dbus", ("--system", "--address", "--dest", "--object-path"), ("switch-private-to-system-bus", "select-privileged-service", "invoke-privileged-method")),
    "systemctl": _cap("service-lifecycle", ("--system", "--host", "-H", "--machine", "--root", "--property", "-p"), ("restart-or-reload-service", "modify-unit-property", "switch-target-authority")),
    "systemd-run": _cap("service-lifecycle", ("--system", "--host", "-H", "--property", "-p", "--setenv", "--unit"), ("execute-transient-unit", "set-process-environment", "switch-target-authority")),
    "docker": _cap("container-supervisor", ("-H", "--host", "--context", "-v", "--volume", "--privileged", "--entrypoint", "-e"), ("switch-daemon-socket", "mount-host-filesystem", "privileged-exec")),
    "podman": _cap("container-supervisor", ("--url", "--connection", "-v", "--volume", "--privileged", "--entrypoint"), ("switch-daemon-socket", "mount-host-filesystem", "privileged-exec")),
    "ssh": _cap("remote-transport", ("-o", "-F", "-i", "ProxyCommand"), ("execute-proxy-command", "load-config")),
    "scp": _cap("remote-transport", ("-o", "-F", "-S"), ("execute-helper-command", "write-file")),
    "rsync": _cap("remote-transport", ("-e", "--rsh", "--rsync-path", "--config"), ("execute-helper-command", "write-file")),
    "git": _cap("vcs-helper", ("-c", "--config-env", "--upload-pack", "--receive-pack", "--exec-path"), ("execute-configured-helper", "override-config")),
    "curl": _cap("http-transfer", ("-o", "-O", "--output", "-K", "--config", "-T", "--next"), ("write-arbitrary-file", "load-config", "redirect-destination")),
    "wget": _cap("http-transfer", ("-O", "--output-document", "-P", "--config"), ("write-arbitrary-file", "load-config")),
    "tar": _cap("archive-exec", ("--checkpoint-action", "--to-command", "-I", "--use-compress-program", "-C"), ("execute-helper-command", "extract-outside-directory")),
    "find": _cap("archive-exec", ("-exec", "-execdir", "-ok", "-fprint"), ("execute-helper-command", "write-file")),
    "openssl": _cap("crypto-config", ("-config", "-engine", "-provider", "-out"), ("load-engine-or-provider", "write-file")),
    "nginx": _cap("service-lifecycle", ("-c", "-g", "-p", "-s"), ("load-config", "reload-service")),
    "env": _cap("env-exec", ("-S", "--split-string", "-u", "-i"), ("modify-process-environment", "execute-command")),
    "sudo": _cap("privilege-exec", ("-u", "-g", "-E", "-C"), ("switch-uid-authority", "preserve-environment")),
    "mount": _cap("privilege-fs", ("-o", "-t", "--bind"), ("mount-filesystem", "override-path-authority")),
}

_ROUTE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("python-http", re.compile(r"@\w+\.(?:route|get|post|put|patch|delete)\(\s*['\"]([^'\"]+)['\"]")),
    ("js-http", re.compile(r"\b(?:app|router|fastify|server)\.(?:get|post|put|patch|delete|all|use)\(\s*['\"]([^'\"]+)['\"]")),
    ("go-http", re.compile(r"\b(?:HandleFunc|Handle|GET|POST|PUT|PATCH|DELETE)\(\s*\"([^\"]+)\"")),
    ("rust-http", re.compile(r"\.route\(\s*\"([^\"]+)\"")),
    ("rust-actix", re.compile(r"#\[(?:get|post|put|patch|delete)\(\s*\"([^\"]+)\"")),
)
_AUTH_HINT_RE = re.compile(
    r"\b(?:auth|login_required|require_auth|Depends|verify_token|jwt|bearer|authorization|session|csrf|permission|acl|polkit)\b",
    re.IGNORECASE,
)
_WRITE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bopen\(\s*([^,\n]+),\s*['\"][^'\"]*[wa+][^'\"]*['\"]"),
    re.compile(r"([A-Za-z0-9_./\"'()\[\]-]+)\.(?:write_text|write_bytes)\("),
    re.compile(r"\bfs\.(?:writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream)\(\s*([^,\n)]+)"),
    re.compile(r"\b(?:os\.WriteFile|os\.Create|ioutil\.WriteFile)\(\s*([^,\n)]+)"),
    re.compile(r"\b(?:fs::write|OpenOptions::new\([^)]*\).*?\.write\(\s*true\s*\).*?\.open\()\s*([^,\n)]+)"),
)
_LIFECYCLE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("systemctl-lifecycle", re.compile(r"\bsystemctl\b[^\n]*(?:\brestart\b|\breload\b|\bstart\b|\bdaemon-reload\b)")),
    ("dbus-systemd-lifecycle", re.compile(r"\b(?:RestartUnit|ReloadUnit|ReloadOrRestartUnit|StartTransientUnit|org\.freedesktop\.systemd1)\b")),
    ("signal-reload", re.compile(r"\b(?:SIGHUP|SIGTERM|reload_service|restart_service)\b")),
    ("shell-source-exec", re.compile(r"(?:^|[;&|]\s*)(?:source|\.)\s+([^\s;&|]+)")),
)
_NON_PY_CMD_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("rust-command", re.compile(r"Command::new\(\s*\"([^\"]+)\"\s*\)([^\n;]{0,240})")),
    ("go-exec", re.compile(r"\bexec\.Command\(\s*\"([^\"]+)\"\s*,([^\n)]+)")),
    ("js-spawn", re.compile(r"\b(?:spawn|spawnSync|execFile|execFileSync)\(\s*['\"]([^'\"]+)['\"]\s*,\s*\[([^\]]+)\]")),
)
_ABS_PATH_RE = re.compile(r"(/[\w./{}-]+)")


def _nid(prefix: str, seed: str) -> str:
    return f"{prefix}-{hashlib.sha256(seed.encode('utf-8')).hexdigest()[:14]}"


def _tool_basename(raw: str) -> str:
    cleaned = raw.strip().strip("\"'")
    return Path(cleaned).name if cleaned else ""


def _const_str(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _flatten_py_argv(node: ast.AST) -> list[ast.AST] | None:
    if isinstance(node, (ast.List, ast.Tuple)):
        return list(node.elts)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _flatten_py_argv(node.left)
        right = _flatten_py_argv(node.right)
        if left is not None and right is not None:
            return left + right
    return None


def _resolve_local_argv_lists(tree: ast.AST) -> dict[str, list[ast.AST]]:
    """Collect simple `cmd = [...]` / `cmd.append(x)` / `cmd.extend([...])` bindings."""
    bindings: dict[str, list[ast.AST]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            elts = _flatten_py_argv(node.value)
            if elts is not None:
                bindings[node.targets[0].id] = list(elts)
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name) and isinstance(node.op, ast.Add):
            extra = _flatten_py_argv(node.value)
            if extra is not None and node.target.id in bindings:
                bindings[node.target.id].extend(extra)
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in bindings
            and node.args
        ):
            if node.func.attr == "append":
                bindings[node.func.value.id].append(node.args[0])
            elif node.func.attr == "extend":
                extra = _flatten_py_argv(node.args[0])
                if extra is not None:
                    bindings[node.func.value.id].extend(extra)
                else:
                    bindings[node.func.value.id].append(node.args[0])
    return bindings


def _analyze_python_subprocesses(rel: str, text: str) -> list[dict[str, Any]]:
    try:
        tree = ast.parse(text, filename=rel)
    except SyntaxError:
        return []
    local_lists = _resolve_local_argv_lists(tree)
    hits: list[dict[str, Any]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func_name = ""
        if isinstance(node.func, ast.Attribute):
            func_name = node.func.attr
            mod_name = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
            if mod_name == "subprocess" and func_name in {"run", "Popen", "call", "check_call", "check_output"}:
                pass
            elif func_name in {"create_subprocess_exec", "execv", "execvp", "execve", "spawnv", "spawnvp"}:
                pass
            else:
                continue
        else:
            continue

        shell_true = any(
            kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
            for kw in node.keywords
        )
        if not node.args:
            continue
        argv_nodes = _flatten_py_argv(node.args[0])
        if argv_nodes is None and isinstance(node.args[0], ast.Name):
            argv_nodes = local_lists.get(node.args[0].id)
        if argv_nodes is None and func_name == "create_subprocess_exec":
            argv_nodes = list(node.args)
        if not argv_nodes:
            if shell_true:
                hits.append(
                    {
                        "filePath": rel,
                        "line": node.lineno,
                        "tool": "sh",
                        "invocationKind": f"python:{func_name}:shell=True",
                        "shell": True,
                        "hasEndOfOptionsGuard": False,
                        "optionSensitivePositions": [0],
                        "flagValuePositions": [],
                        "toolCapabilities": ["arbitrary-shell-command"],
                        "toolCategory": "shell",
                        "authorityFlags": [],
                    }
                )
            continue

        first_lit = _const_str(argv_nodes[0])
        tool = _tool_basename(first_lit) if first_lit else "<dynamic-binary>"
        seen_double_dash = False
        option_positions: list[int] = []
        flag_value_positions: list[int] = []
        static_flags: list[str] = []

        for idx, elt in enumerate(argv_nodes[1:], 1):
            lit = _const_str(elt)
            if lit is not None:
                if lit == "--":
                    seen_double_dash = True
                elif lit.startswith("-"):
                    static_flags.append(lit)
                continue
            # Non-literal argument expression
            if isinstance(elt, ast.JoinedStr) and elt.values:
                first_part = _const_str(elt.values[0])
                if first_part and first_part.startswith("-") and "=" in first_part:
                    flag_value_positions.append(idx)
                    static_flags.append(first_part.split("=", 1)[0])
                    continue
            if not seen_double_dash:
                option_positions.append(idx)
            # Check if immediately preceded by a flag literal expecting a value (e.g. ["--address", user_val])
            prev_lit = _const_str(argv_nodes[idx - 1]) if idx >= 1 else None
            if prev_lit and prev_lit.startswith("-") and prev_lit != "--" and "=" not in prev_lit:
                flag_value_positions.append(idx)

        cap_info = TOOL_AUTHORITY_CAPABILITIES.get(tool, {})
        if option_positions or flag_value_positions or shell_true or tool in TOOL_AUTHORITY_CAPABILITIES:
            hits.append(
                {
                    "filePath": rel,
                    "line": node.lineno,
                    "tool": tool,
                    "invocationKind": f"python:{func_name}",
                    "shell": shell_true,
                    "hasEndOfOptionsGuard": seen_double_dash,
                    "optionSensitivePositions": option_positions,
                    "flagValuePositions": sorted(set(flag_value_positions)),
                    "staticFlags": static_flags,
                    "toolCategory": cap_info.get("category", "external-command"),
                    "toolCapabilities": list(cap_info.get("capabilities", ())),
                    "authorityFlags": list(cap_info.get("authorityFlags", ())),
                }
            )
    return hits


def _analyze_non_py_subprocesses(rel: str, text: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for kind, pat in _NON_PY_CMD_PATTERNS:
            m = pat.search(line)
            if not m:
                continue
            tool = _tool_basename(m.group(1))
            tail = m.group(2)
            has_guard = '"--"' in tail or "'--'" in tail
            # Heuristic: check for variable arguments (identifiers not enclosed in quotes)
            stripped_lits = re.sub(r"\"[^\"]*\"|'[^']*'", "", tail)
            has_var = bool(re.search(r"\b[A-Za-z_]\w*\b", re.sub(r"\b(?:arg|args|vec|format)\b", "", stripped_lits)))
            cap_info = TOOL_AUTHORITY_CAPABILITIES.get(tool, {})
            if (has_var and not has_guard) or tool in TOOL_AUTHORITY_CAPABILITIES:
                hits.append({
                    "filePath": rel, "line": lineno, "tool": tool, "invocationKind": kind, "shell": False,
                    "hasEndOfOptionsGuard": has_guard,
                    "optionSensitivePositions": [1] if (has_var and not has_guard) else [],
                    "flagValuePositions": [],
                    "staticFlags": re.findall(r"['\"](--?[A-Za-z0-9_-]+)['\"]", tail),
                    "toolCategory": cap_info.get("category", "external-command"),
                    "toolCapabilities": list(cap_info.get("capabilities", ())),
                    "authorityFlags": list(cap_info.get("authorityFlags", ())),
                })
    return hits


def _parse_systemd_unit(rel: str, text: str) -> dict[str, Any]:
    section = ""
    data: dict[str, list[str]] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            data.setdefault(f"{section}.{k.strip()}", []).append(v.strip())
    users = data.get("Service.User", [])
    user = users[-1] if users else "root(implicit-system-unit)"
    is_privileged = user in {"root", "0", "root(implicit-system-unit)"} or bool(
        data.get("Service.AmbientCapabilities")
    )
    env_files = [p.lstrip("-") for p in data.get("Service.EnvironmentFile", [])]
    exec_starts = data.get("Service.ExecStart", []) + data.get("Service.ExecStartPre", [])
    rw_paths = [tok for entry in data.get("Service.ReadWritePaths", []) for tok in entry.split()]
    listen = data.get("Socket.ListenStream", []) + data.get("Socket.ListenDatagram", [])
    watch_paths = data.get("Path.PathChanged", []) + data.get("Path.PathModified", [])
    consumed_paths = list(dict.fromkeys(env_files + watch_paths))
    for cmd in exec_starts:
        for p in _ABS_PATH_RE.findall(cmd):
            if p not in consumed_paths:
                consumed_paths.append(p)
    return {
        "filePath": rel, "unitName": Path(rel).name, "kind": "systemd-unit",
        "user": user, "privileged": is_privileged,
        "capabilities": data.get("Service.AmbientCapabilities", []),
        "execStart": exec_starts, "execReload": data.get("Service.ExecReload", []),
        "environmentFiles": env_files, "readWritePaths": rw_paths,
        "listenAddresses": listen, "consumedPaths": consumed_paths,
    }


def _parse_proxy_or_policy(rel: str, text: str) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    if "<busconfig" in text and "<policy" in text:
        dests = sorted(set(re.findall(r"(?:send_destination|own)\s*=\s*\"([^\"]+)\"", text)))
        users = sorted(set(re.findall(r"<policy\s+(?:user|group)\s*=\s*\"([^\"]+)\"", text)))
        records.append({"filePath": rel, "kind": "dbus-policy", "busDestinations": dests, "policyPrincipals": users, "privileged": "root" in users or bool(dests)})
    if "proxy_pass" in text or "reverse_proxy" in text:
        listens = sorted(set(re.findall(r"\blisten\s+([^;\n]+)", text)))
        routes = sorted(set(re.findall(r"\blocation\s+([^{\s]+)", text)))
        upstreams = sorted(set(re.findall(r"\b(?:proxy_pass|reverse_proxy)\s+([^;\s]+)", text)))
        has_auth = bool(re.search(r"\b(?:auth_basic|auth_request|basicauth)\b", text))
        records.append({"filePath": rel, "kind": "reverse-proxy", "listenAddresses": listens, "routes": routes, "upstreams": upstreams, "hasProxyAuth": has_auth})
    if rel.endswith(".rules") and "polkit.addRule" in text:
        actions = sorted(set(re.findall(r"[\"']([a-z0-9.-]+\.[a-z0-9.-]+)[\"']", text)))
        records.append({"filePath": rel, "kind": "polkit-rule", "actions": actions[:20], "privileged": True})
    return records


_DOCKERFILE_RE = re.compile(r"^(?:dockerfile|containerfile)(?:\..+)?$|\.dockerfile$", re.IGNORECASE)


def _parse_dockerfile(rel: str, text: str) -> dict[str, Any]:
    """Describe the final stage. Root inside a container is not root on its host, so it is never ``privileged``."""
    lines = [line.strip() for line in re.sub(r"\\\r?\n", " ", text).splitlines() if line.strip() and not line.strip().startswith("#")]
    last = max((i for i, line in enumerate(lines) if re.match(r"(?i)from\s", line)), default=0)
    found: dict[str, list[str]] = {}
    for line in lines[last:]:
        word, _, rest = line.partition(" ")
        found.setdefault(word.upper(), []).append(rest.strip())
    user = found.get("USER", ["root(implicit-container-user)"])[-1]
    start = [*found.get("ENTRYPOINT", [])[-1:], *found.get("CMD", [])[-1:]]
    return {
        "filePath": rel, "unitName": Path(rel).name, "kind": "container-image", "user": user, "privileged": False,
        "containerRoot": user.split(":")[0] in {"root", "0", "root(implicit-container-user)"},
        "execStart": start, "listenAddresses": [port for item in found.get("EXPOSE", []) for port in item.split()],
        "consumedPaths": list(dict.fromkeys(p for cmd in start for p in _ABS_PATH_RE.findall(cmd))),
    }


def _enclosing(functions: list[Function], line: int) -> Function | None:
    return min((fn for fn in functions if fn.line <= line <= fn.end), key=lambda fn: fn.end - fn.line, default=None)


def _route_handlers(graph: CallGraph, functions: list[Function], ingress: dict[str, Any], source_line: str) -> list[Function]:
    """The functions a route runs: the decorated one, the inline one, or those named on its line."""
    line = int(ingress["line"])
    if source_line.lstrip().startswith(("@", "#[")):
        below = [fn for fn in functions if line < fn.line <= line + 8]
        return [min(below, key=lambda fn: fn.line)] if below else []
    named = [graph.resolve(ingress["filePath"], name) for name in re.findall(r"[A-Za-z_$][\w$]*", source_line.split(ingress["route"], 1)[-1])]
    return [fn for fn in functions if fn.line == line] + [fn for fn in named if fn is not None]


def _paths_overlap(writer_expr: str, consumer_path: str) -> bool:
    """Whether a write expression may name the file, or a folder of it, that a service reads."""
    writer = writer_expr.strip()
    target = posixpath.normpath(consumer_path.strip().strip("\"'") or ".")
    if not writer or not target.startswith("/"):
        return False
    literals = [part for part in re.findall(r"[\"'`]([^\"'`]+)", writer)] or [writer]
    absolute = [posixpath.normpath(p) for part in literals for p in _ABS_PATH_RE.findall(part) if part.startswith("/")]
    for path in absolute:
        if path == target or path.startswith(target + "/") or (path.count("/") >= 2 and target.startswith(path + "/")):
            return True
    # os.path.join(base, "agent.env"): only a literal file name counts, never a variable that looks like one
    quoted = writer != literals[0]
    return quoted and not absolute and len(posixpath.basename(target)) >= 4 and posixpath.basename(target) in map(posixpath.basename, literals)


def run_composition_analysis(
    store: CampaignStore,
    source_root: Path,
    *,
    max_files: int = 3000,
) -> dict[str, Any]:
    """Build a compositional control-plane attack graph and persist nodes + edges in store."""
    started = time.monotonic()
    root = source_root.expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"compose source directory does not exist: {root}")

    ingresses: list[dict[str, Any]] = []
    subprocesses: list[dict[str, Any]] = []
    writers: list[dict[str, Any]] = []
    lifecycle_triggers: list[dict[str, Any]] = []
    services: list[dict[str, Any]] = []
    policies: list[dict[str, Any]] = []
    sources: dict[str, tuple[str, list[Function]]] = {}

    visited = 0
    for path in sorted(root.rglob("*")):
        if visited >= max_files:
            break
        if not path.is_file() or path.is_symlink():
            continue
        rel_path = path.relative_to(root)
        if any(part in _IGNORED_DIRS or part.startswith(".") for part in rel_path.parts):
            continue
        rel = rel_path.as_posix()
        if is_dev_server_only_path(rel) or is_cleanroom_excluded(rel, exclude_markdown=False):
            continue
        visited += 1
        suffix = path.suffix.lower()
        name_low = path.name.lower()

        if suffix not in _CODE_EXTS and suffix not in _CONFIG_EXTS and name_low != "caddyfile" and not _DOCKERFILE_RE.search(name_low):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        # 1. Deployment / service configs
        if _DOCKERFILE_RE.search(name_low):
            services.append(_parse_dockerfile(rel, text))
            continue
        if suffix in {".service", ".socket", ".timer", ".path"} or (
            suffix == ".conf" and ("[Service]" in text or "[Unit]" in text or "[Socket]" in text)
        ):
            services.append(_parse_systemd_unit(rel, text))
            continue
        if suffix in {".conf", ".rules"} or name_low == "caddyfile":
            policies.extend(_parse_proxy_or_policy(rel, text))
            continue
        if suffix in {".yml", ".yaml"} and ("services:" in text or "privileged:" in text):
            priv = bool(re.search(r"privileged\s*:\s*true", text, re.IGNORECASE))
            ports = re.findall(r"-\s*[\"']?(\d+:\d+)[\"']?", text)
            if priv or ports:
                services.append({
                    "filePath": rel, "unitName": path.name, "kind": "compose-service",
                    "user": "root" if priv else "container-default", "privileged": priv,
                    "listenAddresses": ports, "consumedPaths": _ABS_PATH_RE.findall(text)[:20],
                })
            continue

        if suffix not in _CODE_EXTS:
            continue

        sources[rel] = (text, source_functions(rel, text))
        # 2. Subprocess argument-position analysis
        if suffix == ".py":
            subprocesses.extend(_analyze_python_subprocesses(rel, text))
        else:
            subprocesses.extend(_analyze_non_py_subprocesses(rel, text))

        lines = text.splitlines()
        for lineno, line in enumerate(lines, 1):
            window = "\n".join(lines[max(0, lineno - 3) : min(len(lines), lineno + 3)])
            # 3. Network/IPC ingress
            for kind, pat in _ROUTE_PATTERNS:
                m = pat.search(line)
                if m:
                    ingresses.append({"filePath": rel, "line": lineno, "kind": kind, "route": m.group(1), "authObserved": bool(_AUTH_HINT_RE.search(window))})
                    break  # one route can match the pattern of two frameworks
            for wpat in _WRITE_PATTERNS:
                wm = wpat.search(line)
                if wm:
                    writers.append({"filePath": rel, "line": lineno, "targetExpr": wm.group(1).strip()[:160], "snippet": line.strip()[:160]})
                    break
            for lkind, lpat in _LIFECYCLE_PATTERNS:
                if lpat.search(line):
                    lifecycle_triggers.append({"filePath": rel, "line": lineno, "kind": lkind, "snippet": line.strip()[:160]})
                    break

    # Follow calls from every route, so that a command is only tied to routes that reach it
    graph = CallGraph((rel, text, functions) for rel, (text, functions) in sources.items())
    cpg_edges: list[tuple[str, str]] = []

    def _absorb_cpg(payload: dict[str, Any]) -> None:
        for pair in payload.get("edges") or ():
            if isinstance(pair, (list, tuple)) and len(pair) == 2 and pair[0] and pair[1]:
                cpg_edges.append((str(pair[0]), str(pair[1])))
            elif isinstance(pair, dict) and pair.get("caller") and pair.get("callee"):
                cpg_edges.append((str(pair["caller"]), str(pair["callee"])))
        if payload.get("caller") and payload.get("callee"):
            cpg_edges.append((str(payload["caller"]), str(payload["callee"])))

    for node in list_nodes(store.conn, kind="observation"):
        payload = node.get("payload") or {}
        if payload.get("category") in {"cpg_evidence", "static_analysis"}:
            _absorb_cpg(payload)
    cpg_dir = store.root / "cpg"
    for cpath in ([*sorted(cpg_dir.glob("*.json"))[:16]] if cpg_dir.is_dir() else []) + (
        [root / ".krineon-cpg.json"] if (root / ".krineon-cpg.json").is_file() else []
    ):
        try:
            doc = json.loads(cpath.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(doc, dict):
            _absorb_cpg(doc)
    if cpg_edges:
        graph.inject_edges(cpg_edges)
    handlers: list[list[Function]] = []
    from_routes: set[int] = set()  # functions that some request makes run
    for ing in ingresses:
        text, functions = sources[ing["filePath"]]
        handlers.append(_route_handlers(graph, functions, ing, text.splitlines()[int(ing["line"]) - 1]))
        reached = graph.reachable(handlers[-1])
        from_routes |= reached.keys()
        ing["reaches"] = sorted({ing["filePath"], *(fn.file for fn in reached.values())})[:20]
    privileged_services = [s for s in services if s.get("privileged")]
    for wrt in writers:
        inside = _enclosing(sources[wrt["filePath"]][1], int(wrt["line"]))
        wrt["reachedByRequest"] = inside is not None and id(inside) in from_routes
    for trg in lifecycle_triggers:
        stems = {Path(str(s["unitName"])).stem for s in privileged_services}
        trg["units"] = sorted(stem for stem in stems if re.search(rf"(?<![\w-]){re.escape(stem)}(?![\w-])", trg["snippet"]))

    # Persist discovered primitives into the canonical DAG store
    svc_ids: dict[str, str] = {}
    for svc in services:
        sid = _nid("OBS-SVC", f"{svc['filePath']}:{svc['unitName']}")
        svc_ids[svc["filePath"]] = sid
        store.upsert_node(sid, "observation", fingerprint=svc["filePath"], payload={"category": "service_authority", **svc})

    ing_ids: list[tuple[str, dict[str, Any]]] = []
    for ing in ingresses:
        iid = _nid("OBS-ING", f"{ing['filePath']}:{ing['line']}:{ing['route']}")
        store.upsert_node(iid, "observation", fingerprint=f"{ing['filePath']}:{ing['route']}", payload={"category": "ingress", **ing})
        ing_ids.append((iid, ing))

    cmd_ids: list[tuple[str, dict[str, Any]]] = []
    for cmd in subprocesses:
        cid = _nid("OBS-CMD", f"{cmd['filePath']}:{cmd['line']}:{cmd['tool']}")
        store.upsert_node(cid, "observation", fingerprint=f"{cmd['filePath']}:{cmd['line']}", payload={"category": "subprocess_argv", **cmd})
        cmd_ids.append((cid, cmd))

    wrt_ids: list[tuple[str, dict[str, Any]]] = []
    for wrt in writers:
        wid = _nid("OBS-WRT", f"{wrt['filePath']}:{wrt['line']}:{wrt['targetExpr']}")
        store.upsert_node(wid, "observation", fingerprint=f"{wrt['filePath']}:{wrt['line']}", payload={"category": "file_writer", **wrt})
        wrt_ids.append((wid, wrt))

    trg_ids: list[tuple[str, dict[str, Any]]] = []
    for trg in lifecycle_triggers:
        tid = _nid("OBS-TRG", f"{trg['filePath']}:{trg['line']}:{trg['kind']}")
        store.upsert_node(tid, "observation", fingerprint=f"{trg['filePath']}:{trg['line']}", payload={"category": "lifecycle_trigger", **trg})
        trg_ids.append((tid, trg))

    # Synthesize compositional candidate chains
    chains: list[dict[str, Any]] = []

    for cid, cmd in cmd_ids:
        has_arg_inj = bool(cmd.get("optionSensitivePositions") or cmd.get("flagValuePositions") or cmd.get("shell"))
        has_ipc_switch = bool(cmd.get("toolCapabilities"))
        if not (has_arg_inj and has_ipc_switch):
            continue

        runner = _enclosing(sources[cmd["filePath"]][1], int(cmd["line"]))
        callers = graph.reaching(runner) if runner else set()
        linked_ingresses = [item for item, fns in zip(ing_ids, handlers) if any(id(fn) in callers for fn in fns)]
        link_evidence = "call-path"
        if not linked_ingresses:  # the calls could not be followed: the same file is only a hint
            linked_ingresses = [(iid, ing) for iid, ing in ing_ids if ing["filePath"] == cmd["filePath"]]
            link_evidence = "same-file"
        for iid, _ing in linked_ingresses:
            store.link_if_exists(iid, cid, "invokes_argv")

        # Correlate writer -> privileged service consumer pairs
        write_consume_pairs: list[tuple[str, dict[str, Any], str, dict[str, Any], str]] = []
        unreached_pairs: list[tuple[str, dict[str, Any], str, dict[str, Any], str]] = []  # nobody was seen to call the writer
        for wid, wrt in wrt_ids:
            for svc in privileged_services:
                for cpath in svc.get("consumedPaths") or []:
                    if _paths_overlap(wrt["targetExpr"], cpath):
                        sid = svc_ids[svc["filePath"]]
                        store.link_if_exists(wid, sid, "consumes_path")
                        store.link_if_exists(cid, sid, "switches_ipc_authority")
                        (write_consume_pairs if wrt["reachedByRequest"] else unreached_pairs).append((wid, wrt, sid, svc, cpath))
                        break

        # Correlate lifecycle triggers (either direct trigger nodes or tool capability itself)
        tool_triggers_lifecycle = any(
            cap in {"restart-or-reload-service", "trigger-systemd-lifecycle", "reload-service"}
            for cap in cmd.get("toolCapabilities") or []
        )
        used_units = {Path(str(svc["unitName"])).stem for _, _, _, svc, _ in write_consume_pairs}
        matched_triggers = []
        for tid, trg in trg_ids:
            starter = _enclosing(sources[trg["filePath"]][1], int(trg["line"]))
            connected = trg["filePath"] == cmd["filePath"] or (starter is not None and id(starter) in callers)
            if connected or used_units & set(trg["units"]):
                matched_triggers.append((tid, trg))
            for svc in privileged_services:
                if Path(str(svc["unitName"])).stem in trg["units"]:
                    store.link_if_exists(tid, svc_ids[svc["filePath"]], "triggers_lifecycle")

        # A privileged unit elsewhere in the source says nothing: this chain has to touch it.
        started_units = {unit for _, trg in matched_triggers for unit in trg["units"]}
        linked_units = [s for s in privileged_services if Path(str(s["unitName"])).stem in used_units | started_units]
        stage_checks = (
            ("ingress", bool(linked_ingresses)),
            ("service_authority", bool(linked_units)),
            ("argv_option_injection", True),
            ("ipc_authority_transition", True),
            ("persistent_write", any(wrt["reachedByRequest"] for _, wrt in wrt_ids)),
            ("privileged_consumer", bool(write_consume_pairs)),
            ("lifecycle_trigger", bool(matched_triggers or tool_triggers_lifecycle)),
        )
        present_stages = [name for name, ok in stage_checks if ok]
        missing_stages = [name for name, ok in stage_checks if not ok]

        complete = not missing_stages
        facts: list[str] = [
            f"Subprocess {cmd['tool']!r} at {cmd['filePath']}:{cmd['line']} accepts non-literal args in option-sensitive positions {cmd['optionSensitivePositions']} (hasEndOfOptionsGuard={cmd['hasEndOfOptionsGuard']}).",
            f"Utility {cmd['tool']!r} ({cmd['toolCategory']}) exposes authority capabilities: {', '.join(cmd['toolCapabilities'])}.",
        ]
        if linked_ingresses:
            facts.append(
                f"Ingress route {linked_ingresses[0][1]['route']!r} defined at {linked_ingresses[0][1]['filePath']}:{linked_ingresses[0][1]['line']} (authObserved={linked_ingresses[0][1]['authObserved']}, linked by {link_evidence})."
            )
        if write_consume_pairs:
            _, wrt0, _, svc0, cpath0 = write_consume_pairs[0]
            facts.append(
                f"Writer at {wrt0['filePath']}:{wrt0['line']} targets {wrt0['targetExpr']!r}, overlapping privileged unit {svc0['unitName']} ({svc0['user']}) consumed path {cpath0!r}."
            )

        assumptions: list[str] = [
            "Runtime reachability, network exposure, and authentication enforcement of the ingress route are not yet Proof-Kernel verified.",
            "Systemd/service privilege level and write permissions on target paths must be verified in a production-equivalent environment.",
        ]
        if unreached_pairs:
            _, wrt0, _, svc0, cpath0 = unreached_pairs[0]
            assumptions.append(f"No call from a route to the writer at {wrt0['filePath']}:{wrt0['line']} was found, which would write {cpath0!r} for {svc0['unitName']}.")
        if any("implicit" in str(s.get("user", "")) for s in linked_units):
            assumptions.append("Unit omits explicit User=; root authority assumes installation as a system (not --user) systemd unit.")

        chain_id = _nid("HYP-CHAIN", f"{cmd['filePath']}:{cmd['line']}:{cmd['tool']}")
        chain_doc: dict[str, Any] = {
            "chainId": chain_id, "complete": complete, "promotable": False,
            "score": len(present_stages), "maxScore": 7,
            "presentStages": present_stages, "missingStages": missing_stages,
            "tool": cmd["tool"], "filePath": cmd["filePath"], "line": cmd["line"],
            "ingressRoutes": [ing["route"] for _, ing in linked_ingresses],
            "ingressEvidence": link_evidence if linked_ingresses else "none",
            "privilegedUnits": [s["unitName"] for s in linked_units],
            "writeConsumeLinks": [{"writer": f"{w['filePath']}:{w['line']}", "unit": s["unitName"], "path": cp} for _, w, _, s, cp in write_consume_pairs],
            "unreachedWriters": [f"{w['filePath']}:{w['line']}" for _, w, _, _, _ in unreached_pairs][:10],
            "demonstratedFacts": facts, "deploymentAssumptions": assumptions,
            "requiredControls": ["authFailAndPass", "benignBoundaryStay", "manipulatedBoundaryCross", "inertWriteOnly", "lifecycleActivates", "numericUidCanary", "multiRunReplay"],
        }
        store.upsert_node(
            chain_id,
            "hypothesis",
            fingerprint=f"compose:{cmd['filePath']}:{cmd['line']}:{cmd['tool']}",
            payload={"stage": "compose-attack-graph", **chain_doc},
        )
        store.link_if_exists(chain_id, cid, "chain_member")
        for iid, _ in linked_ingresses:
            store.link_if_exists(chain_id, iid, "chain_member")
        for wid, _, sid, _, _ in write_consume_pairs:
            store.link_if_exists(chain_id, wid, "chain_member")
            store.link_if_exists(chain_id, sid, "chain_member")
        for tid, _ in matched_triggers[:3]:
            store.link_if_exists(chain_id, tid, "chain_member")
        chains.append(chain_doc)

    chains.sort(key=lambda c: (-int(c["score"]), c["filePath"], int(c["line"])))

    return {
        "schemaVersion": 1, "stage": "compose", "source": str(root),
        "elapsedSeconds": round(time.monotonic() - started, 3), "filesScanned": visited,
        "counts": {
            "ingresses": len(ingresses), "services": len(services),
            "privilegedServices": len(privileged_services), "policies": len(policies),
            "subprocessArgvSites": len(subprocesses),
            "optionInjectionCandidates": sum(1 for c in subprocesses if c.get("optionSensitivePositions") or c.get("flagValuePositions")),
            "fileWriters": len(writers), "lifecycleTriggers": len(lifecycle_triggers),
            "candidateChains": len(chains), "completeChains": sum(1 for c in chains if c["complete"]),
        },
        "chains": chains, "policies": policies,
        "capabilityChains": plan_chains(store, observations=True, max_chains=10),
    }
