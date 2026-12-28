"""Native Go fuzzing in ``hunt``: the module's own ``FuzzXxx`` functions, and generated ones.

Go has no memory-safety oracle here, so a crash is recorded as a *lead* with its input, never as
a verdict. Whether it matters depends on who can send that input: a panic that ends a server
can be proved with ``web-dos``, a broken check with the matching web or boundary oracle.

A fuzz function is generated for an exported function that takes at least one ``[]byte``,
``string`` or ``io.Reader`` and otherwise only plain values. Anything else is skipped.
Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import hashlib
import re
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from krineon.discovery.cleanroom import is_cleanroom_excluded
from krineon.discovery.fuzz_build import run_group
from krineon.kernel import ProofKernel, TargetKind, TargetSpec
from krineon.store import CampaignStore

_FUZZ_RE = re.compile(r"^func (Fuzz\w*)\(\w+ \*testing\.F\)", re.MULTILINE)
_FUNC_RE = re.compile(r"^func ([A-Z]\w*)\(([^()]*)\)", re.MULTILINE)
_PACKAGE_RE = re.compile(r"^package (\w+)", re.MULTILINE)
_PLAIN = frozenset(
    "[]byte string bool byte rune float32 float64 int int8 int16 int32 int64 uint uint8 uint16 uint32 uint64".split()
)
_INPUTS = frozenset({"[]byte", "string", "io.Reader"})
# Calls that touch the machine, or that are documented to panic, make bad fuzz targets.
_SKIP_RE = re.compile(r"^Must|Open|Exec|Run|Remove|Delete|Write|Save|Load|Listen|Dial|Serve|File|Dir|Path|Command|Panic|Fatal")
_FAILURE_RE = re.compile(r"^\s*(?:testing\.go:\d+: )?(panic: .*|fatal error: .*|\S+_test\.go:\d+: .*)$", re.MULTILINE)
_FRAME_RE = re.compile(r"^\s+(\S+\.go):(\d+)", re.MULTILINE)
_CORPUS_RE = re.compile(r"Failing input written to (testdata/fuzz/\S+)")
_EXECS_RE = re.compile(r"execs: (\d+)")
_INTERESTING_RE = re.compile(r"new interesting: \d+ \(total: (\d+)\)")
_GENERATED = "krineon_generated_fuzz_test.go"


@dataclass(frozen=True)
class GoTarget:
    package: str  # directory inside the module, "." for its root
    function: str
    tests: str  # the exported function a generated target calls, or ""


def is_go_target(spec: TargetSpec) -> bool:
    return bool(shutil.which("go")) and spec.kind == TargetKind.GIT_BUILD and (Path(spec.source_uri) / "go.mod").is_file()


def _parameters(raw: str) -> list[str] | None:
    """Parameter types in order, or None when one of them is not understood."""
    types: list[str] = []
    waiting = 0
    for part in filter(None, (p.strip() for p in raw.split(","))):
        words = part.split(None, 1)
        if len(words) == 1:
            if words[0] in _PLAIN | {"io.Reader"}:  # an unnamed parameter
                types.append(words[0])
            else:
                waiting += 1  # "a, b string": the type follows
            continue
        types += [words[1].strip()] * (waiting + 1)
        waiting = 0
    if waiting or not set(types) <= _PLAIN | _INPUTS or not _INPUTS & set(types):
        return None
    return types


def _generate(name: str, types: list[str]) -> str:
    plain = ["[]byte" if t == "io.Reader" else t for t in types]
    seeds = {"[]byte": '[]byte("0")', "string": '"0"', "bool": "false"}
    seed = ", ".join(seeds.get(t, f"{t}(0)") for t in plain)
    params = ", ".join(f"a{i} {t}" for i, t in enumerate(plain))
    args = ", ".join(f"bytes.NewReader(a{i})" if t == "io.Reader" else f"a{i}" for i, t in enumerate(types))
    return f"func FuzzKrineon{name}(f *testing.F) {{\n\tf.Add({seed})\n\tf.Fuzz(func(t *testing.T, {params}) {{ {name}({args}) }})\n}}\n"


def prepare_go_targets(root: Path) -> list[GoTarget]:
    """Find the module's fuzz functions and write new ones for functions that have none."""
    found: list[GoTarget] = []
    generated: list[GoTarget] = []
    folders: dict[Path, list[Path]] = {}
    for path in sorted(root.rglob("*.go")):
        rel = path.relative_to(root)
        nested = any((parent / "go.mod").is_file() for parent in path.parents if parent != root and root in parent.parents)
        if path.is_symlink() or nested or {"vendor", "testdata"} & set(rel.parts):
            continue
        folders.setdefault(path.parent, []).append(path)
    for folder, files in folders.items():
        texts = {path: path.read_text(encoding="utf-8", errors="replace") for path in files}
        package = folder.relative_to(root).as_posix()
        existing = [name for path, text in texts.items() if path.name.endswith("_test.go") for name in _FUZZ_RE.findall(text)]
        found += [GoTarget(package, name, "") for name in existing]
        sources = [t for p, t in texts.items() if not p.name.endswith("_test.go") and not is_cleanroom_excluded(p.relative_to(root))]
        names = {m[1] for t in sources if (m := _PACKAGE_RE.search(t))}
        if len(names) != 1:
            continue
        bodies: list[str] = []
        for name, raw in (match for text in sources for match in _FUNC_RE.findall(text)):
            types = _parameters(raw)
            if types and not _SKIP_RE.search(name):
                bodies.append(_generate(name, types))
                generated.append(GoTarget(package, f"FuzzKrineon{name}", name))
        if bodies:
            imports = '"testing"' if not any("bytes.NewReader" in b for b in bodies) else '"bytes"\n\t"testing"'
            text = f"package {names.pop()}\n\nimport (\n\t{imports}\n)\n\n" + "\n".join(bodies)
            (folder / _GENERATED).write_text(text, encoding="utf-8")
    return found + generated


def _classify(log: str, root: Path) -> tuple[str, str, int]:
    """``(message, file, line)`` of the first failure, preferring a frame in the module's own code."""
    failure = _FAILURE_RE.search(log)
    if failure is None:
        return "", "", 0
    message = " ".join(failure[1].split())[:300]
    for path, line in _FRAME_RE.findall(log[failure.end() :]):
        name = Path(path)
        if name.is_absolute() and root in name.parents and not path.endswith("_test.go"):
            return message, name.relative_to(root).as_posix(), int(line)
    return message, "", 0


class GoHunt:
    """Fuzz functions of one module, tried in turn over the rounds of a hunt."""

    mode = "go-fuzz"

    def __init__(self, store: CampaignStore, kernel: ProofKernel, spec: TargetSpec, work_dir: Path) -> None:
        self.store, self.spec, self.work_dir = store, spec, work_dir
        self.root = (work_dir / "go-src").resolve()
        # The Kernel's copy leaves out nothing that a build needs, tests included.
        kernel._materialize_source(spec, self.root)
        out = work_dir / "go-out"
        out.mkdir()
        self.env = {"GOFLAGS": "-buildvcs=false", **kernel._build_env(spec, self.root, out), "GOTOOLCHAIN": "local"}
        self.targets = prepare_go_targets(self.root)
        self.broken: dict[str, str] = {}
        self._next = 0

    def round(self, *, seconds: int, workers: int) -> dict[str, Any]:
        """Fuzz one function after another. The first build is slow and not part of the time asked for."""
        entry: dict[str, Any] = {"executions": 0, "maxCov": 0, "functions": [], "leads": []}
        usable = [t for t in self.targets if f"{t.package}:{t.function}" not in self.broken]
        count = max(1, min(len(usable), seconds // 10))
        batch = [usable[(self._next + i) % len(usable)] for i in range(count)] if usable else []
        self._next += len(batch)
        for target in batch:
            share = max(1, seconds // len(batch))
            command = ["go", "test", "-run=^$", f"-fuzz=^{target.function}$", f"-fuzztime={share}s", f"-parallel={max(1, workers)}"]
            _, log = run_group(
                [*command, f"./{target.package}"],
                cwd=self.root,
                env=self.env,
                timeout=share + 180,
                log_path=self.work_dir / "go-fuzz.log",
            )
            key = f"{target.package}:{target.function}"
            executions = max(map(int, _EXECS_RE.findall(log)), default=0)
            entry["executions"] += executions
            entry["maxCov"] = max([entry["maxCov"], *map(int, _INTERESTING_RE.findall(log))])
            entry["functions"].append(key)
            message, file_path, line = _classify(log, self.root)
            written = _CORPUS_RE.search(log)
            if message and (written or executions):
                entry["leads"].append(self._lead(target, message, file_path, line, written[1] if written else "", log))
                self.broken[key] = message  # Go stops at the first failure, so the next round looks elsewhere
            elif not executions:
                self.broken[key] = " ".join(log.split())[-300:]
        return entry

    def _lead(self, target: GoTarget, message: str, file_path: str, line: int, corpus: str, log: str) -> dict[str, Any]:
        artifact = self.root / target.package / corpus
        raw = artifact.read_bytes() if corpus and artifact.is_file() else log.encode("utf-8")
        what = target.tests or target.function
        fingerprint = re.sub(r"\b(?:0x[0-9a-f]+|\d+)\b", "N", message)
        node_id = f"LEAD-GO-{hashlib.sha256(f'{file_path}:{line}:{fingerprint}'.encode()).hexdigest()[:16]}"
        payload = {
            "stage": "hunt",
            "ruleId": "go-fuzz-failure",
            "oracleId": "semantic-review",
            "specId": self.spec.spec_id,
            "title": f"{what} fails on fuzzed input",
            "summary": f"{target.package}: {what}: {message}",
            "filePath": file_path or None,
            "startLine": line or None,
            "function": what,
            "priority": 70,
            "nextStep": "show who can send this input, then prove the effect: web-dos if it ends a server",
        }
        blob = self.store.put_blob(raw)
        self.store.upsert_node(node_id, "lead", fingerprint=node_id, payload=payload, blob_sha256=blob)
        return {"leadId": node_id, "summary": payload["summary"], "filePath": file_path, "startLine": line, "inputSha256": blob}
