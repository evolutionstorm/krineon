"""Native Go fuzzing in ``hunt``: the module's own ``FuzzXxx`` functions, and generated ones.

Go has no memory-safety oracle here, so a crash is recorded as a *lead* with its input, never as
a verdict. Whether it matters depends on who can send that input: a panic that ends a server
can be proved with ``web-dos``, a broken check with the matching web or boundary oracle.

A fuzz function is generated for an exported function that takes at least one ``[]byte``,
``string`` or ``io.Reader`` and otherwise only plain values. Anything else is skipped.

Go stops at the first failure. Every fuzz function therefore gets a guard in the working copy, which
lets a panic pass when its place is already known, and fuzzing goes on until the time is used up. The
guard also reports inputs that take seconds or allocate hundreds of megabytes. A module that starts
goroutines is fuzzed with the race detector for half of the time.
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
_STRUCT_RE = re.compile(r"^type ([A-Z]\w*) struct\s*\{", re.MULTILINE)
_METHOD_RE = re.compile(r"^func \(\s*\w+\s+\*?([A-Z]\w*)\s*\)\s+([A-Z]\w*)\(([^()]*)\)", re.MULTILINE)
_CTOR_RE = re.compile(r"^func (New[A-Z]\w*)\(([^()]*)\)\s*(?:\(\s*\*?([A-Z]\w*)\s*,\s*error\s*\)|\*?([A-Z]\w*))", re.MULTILINE)
_PACKAGE_RE = re.compile(r"^package (\w+)", re.MULTILINE)
_PLAIN = frozenset(
    "[]byte string bool byte rune float32 float64 int int8 int16 int32 int64 uint uint8 uint16 uint32 uint64".split()
)
_INPUTS = frozenset({"[]byte", "string", "io.Reader"})
# Calls that touch the machine, or that are documented to panic, make bad fuzz targets.
_SKIP_RE = re.compile(r"^Must|Open|Exec|Run|Remove|Delete|Write|Save|Load|Listen|Dial|Serve|File|Dir|Path|Command|Panic|Fatal")
# Struct methods on in-memory containers/parsers routinely use Write/Delete/Remove/Load/Save/Open/Run.
_METHOD_SKIP_RE = re.compile(r"^Must|Exec|Listen|Dial|Serve|Command|Panic|Fatal")
_FAILURE_RE = re.compile(r"^\s*(?:testing\.go:\d+: )?(panic: .*|fatal error: .*|\S+_test\.go:\d+: .*)$", re.MULTILINE)
_FRAME_RE = re.compile(r"^\s+(\S+\.go):(\d+)", re.MULTILINE)
_CORPUS_RE = re.compile(r"Failing input written to (testdata/fuzz/\S+)")
_EXECS_RE = re.compile(r"execs: (\d+)")
_INTERESTING_RE = re.compile(r"new interesting: \d+ \(total: (\d+)\)")
_ELAPSED_RE = re.compile(r"fuzz: elapsed: (?:(\d+)m)?(\d+)s")
_OWN_BODY_RE = re.compile(r"(\.Fuzz\(\s*func\(\s*([A-Za-z]\w*)\s+\*testing\.T\b[^{}]*\)\s*\{)")
_GOROUTINE_RE = re.compile(r"^\s*go\s+(?:func\b|[\w.]+\()|\b(?:sync\.(?:Mutex|RWMutex|WaitGroup|Map|Pool|Once)|net/http|http\.Handler)\b", re.MULTILINE)
_PKG_VAR_RE = re.compile(r"^var\s+(?:\w+\s*=|\w+\s+(?:map\[|\[\]|[\w.*]+))", re.MULTILINE)
_NO_RACE_RE = re.compile(r"-race requires cgo|C compiler|race is not supported|-race is only supported|exec: \"(?:gcc|clang|cc)\"")
_RACE = "WARNING: DATA RACE"
_GENERATED = "krineon_generated_fuzz_test.go"
_HANG_SECONDS = 6
_MAX_RUNS = 12  # of one function in one round
_GUARD = """package %s

import (
	"fmt"
	"os"
	"runtime"
	"runtime/metrics"
	"strings"
	"testing"
	"time"
)

type krineonMark struct {
	at    time.Time
	bytes uint64
}

func krineonNow() krineonMark {
	s := []metrics.Sample{{Name: "/gc/heap/allocs:bytes"}}
	metrics.Read(s)
	return krineonMark{time.Now(), s[0].Value.Uint64()}
}

func krineonGuard(t *testing.T, start krineonMark) {
	failure := recover()
	if failure == nil {
		if t.Failed() || t.Skipped() {
			return
		}
		now := krineonNow()
		if os.Getenv("KRINEON_SLOW") != "" {
			if spent := now.at.Sub(start.at); spent > time.Second {
				t.Error(fmt.Sprintf("krineon: slow input: %%.1f seconds", spent.Seconds()))
				return
			}
		}
		if os.Getenv("KRINEON_MEM") != "" {
			if used := (now.bytes - start.bytes) >> 20; used >= 512 {
				t.Error(fmt.Sprintf("krineon: memory-heavy input: %%d MB", used))
			}
		}
		return
	}
	calls := make([]uintptr, 64)
	frames := runtime.CallersFrames(calls[:runtime.Callers(2, calls)])
	for {
		frame, more := frames.Next()
		if strings.HasPrefix(frame.File, os.Getenv("KRINEON_ROOT")+"/") && !strings.HasSuffix(frame.File, "_test.go") {
			if strings.Contains(os.Getenv("KRINEON_KNOWN"), fmt.Sprintf("|%%s:%%d|", frame.File, frame.Line)) {
				return
			}
			break
		}
		if !more {
			break
		}
	}
	panic(failure)
}
"""


@dataclass(frozen=True)
class GoTarget:
    package: str  # directory inside the module, "." for its root
    function: str
    tests: str  # the exported function a generated target calls, or ""


_GO_BUILD_RE = re.compile(r"(?:^|[/\s;&|])go\s+(?:build|test|install|run)\b")
_NON_GO_BUILD_RE = re.compile(
    r"(?:^|[/\s;&|:=}-])(?:clang|gcc|cc|g\+\+|c\+\+|clang\+\+)(?:-\d+)?(?:\s|$|[}\"'/])"
    r"|\$\{(?:CC|CXX)\b"
    r"|\b(?:cmake|meson|ninja|autoreconf|autoconf|automake|scons|cargo|rustc|krineon-harness|krineon_harness\.(?:c|cpp))\b"
    r"|(?:^|[/\s;&|])\./configure\b"
    r"|-fsanitize="
    r"|(?:^|[\s\"'/])[^\s\"']+\.(?:c|cc|cpp|cxx)\b",
    re.IGNORECASE,
)
_MAKE_BUILD_RE = re.compile(r"(?:^|[/\s;&|])g?make(?:\s|$)")


def is_go_target(spec: TargetSpec) -> bool:
    """A Go module target, unless the target itself is a C/C++/Rust build or non-Go harness."""
    if not shutil.which("go") or spec.kind != TargetKind.GIT_BUILD:
        return False
    root = Path(spec.source_uri)
    if not (root / "go.mod").is_file():
        return False
    harness_meta = spec.metadata.get("harness")
    if isinstance(harness_meta, dict) and harness_meta.get("language") != "go":
        return False
    command = " ".join(map(str, spec.build_command or ()))
    if _GO_BUILD_RE.search(command):
        return True
    if _NON_GO_BUILD_RE.search(command):
        return False
    if _MAKE_BUILD_RE.search(command):
        makefile = next((root / name for name in ("Makefile", "GNUmakefile", "makefile") if (root / name).is_file()), None)
        if makefile is None:
            return False
        try:
            mtext = makefile.read_text(encoding="utf-8", errors="replace")[:65536]
        except OSError:
            return False
        if not _GO_BUILD_RE.search(mtext):
            return False
    for p in root.rglob("*.go"):
        rel = p.relative_to(root)
        nested = any((parent / "go.mod").is_file() for parent in p.parents if parent != root and root in parent.parents)
        if not p.is_symlink() and not nested and not ({"vendor", "testdata", ".git"} & set(rel.parts)):
            return True
    return False


def _parameters(raw: str, *, require_input: bool = True) -> list[str] | None:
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
    if waiting or not set(types) <= _PLAIN | _INPUTS or (require_input and not _INPUTS & set(types)):
        return None
    return types


def _generate(name: str, types: list[str]) -> str:
    plain = ["[]byte" if t == "io.Reader" else t for t in types]
    seeds = {"[]byte": '[]byte("0")', "string": '"0"', "bool": "false"}
    seed = ", ".join(seeds.get(t, f"{t}(0)") for t in plain)
    params = ", ".join(f"a{i} {t}" for i, t in enumerate(plain))
    args = ", ".join(f"bytes.NewReader(a{i})" if t == "io.Reader" else f"a{i}" for i, t in enumerate(types))
    return f"func FuzzKrineon{name}(f *testing.F) {{\n\tf.Add({seed})\n\tf.Fuzz(func(t *testing.T, {params}) {{ defer krineonGuard(t, krineonNow()); {name}({args}) }})\n}}\n"


def _generate_struct_methods(struct_name: str, ctor: tuple[str, list[str], bool] | None, methods: list[tuple[str, list[str]]]) -> tuple[str, bool, bool]:
    """Generate a stateful fuzz target calling exported methods on a Go struct (with optional concurrent race mode)."""
    needs_bytes = False
    cases: list[str] = []
    for idx, (mname, mtypes) in enumerate(methods[:16]):
        args: list[str] = []
        for t in mtypes:
            if t == "[]byte":
                args.append("chunk")
            elif t == "string":
                args.append("string(chunk)")
            elif t == "io.Reader":
                needs_bytes = True
                args.append("bytes.NewReader(chunk)")
            elif t == "bool":
                args.append("len(chunk)%2 == 1")
            elif t in ("float32", "float64"):
                args.append(f"{t}(len(chunk))")
            else:
                args.append(f"{t}(val)")
        cases.append(f"\t\t\tcase {idx}: obj.{mname}({', '.join(args)})")
    if ctor is not None:
        cname, ctypes, has_err = ctor
        cargs = []
        for t in ctypes:
            if t == "[]byte":
                cargs.append("data")
            elif t == "string":
                cargs.append("string(data)")
            elif t == "io.Reader":
                needs_bytes = True
                cargs.append("bytes.NewReader(data)")
            elif t == "bool":
                cargs.append("false")
            else:
                cargs.append(f"{t}(0)")
        if has_err:
            init_code = f"\t\tobj, err := {cname}({', '.join(cargs)})\n\t\tif err != nil {{ return }}"
        else:
            init_code = f"\t\tobj := {cname}({', '.join(cargs)})"
    else:
        init_code = f"\t\tobj := &{struct_name}{{}}"
    body = (
        f"func FuzzKrineon{struct_name}Methods(f *testing.F) {{\n"
        f'\tf.Add([]byte("\\x00\\x01a\\x01\\x01b"))\n'
        f"\tf.Fuzz(func(t *testing.T, data []byte) {{\n"
        f"\t\tdefer krineonGuard(t, krineonNow())\n"
        f"{init_code}\n"
        f"\t\tstep := func(b []byte) {{\n"
        f"\t\t\tfor i, n := 0, 0; i < len(b) && n < 32; n++ {{\n"
        f"\t\t\t\top := int(b[i]) % {len(cases)}\n"
        f"\t\t\t\ti++\n"
        f"\t\t\t\tsz := 0\n"
        f"\t\t\t\tif i < len(b) {{ sz = int(b[i]); i++ }}\n"
        f"\t\t\t\tif sz > len(b)-i {{ sz = len(b) - i }}\n"
        f"\t\t\t\tchunk := b[i : i+sz]\n"
        f"\t\t\t\ti += sz\n"
        f"\t\t\t\tval := 0\n"
        f"\t\t\t\tif len(chunk) > 0 {{ val = int(chunk[0]) }}\n"
        f"\t\t\t\tswitch op {{\n"
        + "\n".join(cases)
        + "\n\t\t\t\t}\n"
        f"\t\t\t}}\n"
        f"\t\t}}\n"
        f'\t\tif os.Getenv("KRINEON_CONCURRENT") != "" && len(data) >= 4 {{\n'
        f"\t\t\tvar wg sync.WaitGroup\n"
        f"\t\t\twg.Add(2)\n"
        f"\t\t\tmid := len(data) / 2\n"
        f"\t\t\tgo func() {{ defer wg.Done(); step(data[:mid]) }}()\n"
        f"\t\t\tgo func() {{ defer wg.Done(); step(data[mid:]) }}()\n"
        f"\t\t\twg.Wait()\n"
        f"\t\t\treturn\n"
        f"\t\t}}\n"
        f"\t\tstep(data)\n"
        f"\t}})\n"
        f"}}\n"
    )
    return body, needs_bytes, True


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
        guarded: set[str] = set()
        for path, text in texts.items():
            if path.name.endswith("_test.go") and (package_name := _PACKAGE_RE.search(text)):
                changed = _OWN_BODY_RE.sub(r"\1 defer krineonGuard(\2, krineonNow());", text)
                if changed != text:
                    path.write_text(changed, encoding="utf-8")
                    guarded.add(package_name[1])
        sources = [t for p, t in texts.items() if not p.name.endswith("_test.go") and not is_cleanroom_excluded(p.relative_to(root))]
        names = {m[1] for t in sources if (m := _PACKAGE_RE.search(t))}
        bodies: list[str] = []
        needs_bytes = False
        needs_sync = False
        if len(names) == 1:
            for name, raw in (match for text in sources for match in _FUNC_RE.findall(text)):
                types = _parameters(raw)
                if types and not _SKIP_RE.search(name):
                    body = _generate(name, types)
                    needs_bytes |= "bytes.NewReader" in body
                    bodies.append(body)
                    generated.append(GoTarget(package, f"FuzzKrineon{name}", name))
            # Exported structs with constructors or zero-value + exported methods
            structs = sorted({m for text in sources for m in _STRUCT_RE.findall(text)})
            ctors: dict[str, tuple[str, list[str], bool]] = {}
            for text in sources:
                for cname, craw, err_ret, plain_ret in _CTOR_RE.findall(text):
                    sname = err_ret or plain_ret
                    if sname in structs and not _SKIP_RE.search(cname):
                        ctypes = [] if not craw.strip() else _parameters(craw, require_input=False)
                        if ctypes is not None:
                            ctors.setdefault(sname, (cname, ctypes, bool(err_ret)))
            for sname in structs:
                methods: list[tuple[str, list[str]]] = []
                for text in sources:
                    for rtype, mname, mraw in _METHOD_RE.findall(text):
                        if rtype != sname or _METHOD_SKIP_RE.search(mname):
                            continue
                        mtypes = [] if not mraw.strip() else _parameters(mraw, require_input=False)
                        if mtypes is not None:
                            methods.append((mname, mtypes))
                ctor = ctors.get(sname)
                ctor_has_input = bool(ctor and (_INPUTS & set(ctor[1])))
                if methods and (ctor_has_input or any(_INPUTS & set(t) for _, t in methods)):
                    body, nb, ns = _generate_struct_methods(sname, ctor, methods)
                    needs_bytes |= nb
                    needs_sync |= ns
                    bodies.append(body)
                    generated.append(GoTarget(package, f"FuzzKrineon{sname}Methods", f"{sname}.methods"))
        if bodies:
            imp_list = ['"testing"']
            if needs_bytes:
                imp_list.append('"bytes"')
            if needs_sync:
                imp_list.extend(['"os"', '"sync"'])
            imports = "\n\t".join(sorted(imp_list))
            guarded |= names
            text = f"package {names.pop()}\n\nimport (\n\t{imports}\n)\n\n" + "\n".join(bodies)
            (folder / _GENERATED).write_text(text, encoding="utf-8")
        for name in guarded:
            (folder / f"krineon_{name}_guard_test.go").write_text(_GUARD % name, encoding="utf-8")
    return found + generated


def _classify(log: str, root: Path) -> tuple[str, str, int]:
    """``(message, file, line)`` of the first failure, preferring a frame in the module's own code."""
    if _RACE in log:
        message, report = "data race", log[log.index(_RACE) :].split("Goroutine ")[0]
    elif failure := _FAILURE_RE.search(log):
        message, report = " ".join(failure[1].split())[:300], log[failure.end() :]
        message = re.sub(r"^\S+_test\.go:\d+: (?=krineon: )", "", message)
        if "test timed out" in message:  # only the goroutine that is still busy says where
            report = report[max(0, report.find("[running]:"), report.find("[runnable]:")) :] if message else report
    else:
        return "", "", 0
    for path, line in _FRAME_RE.findall(report):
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
        self.env["KRINEON_ROOT"] = str(self.root)
        self.targets = prepare_go_targets(self.root)
        sources = [p.read_text(encoding="utf-8", errors="replace") for p in self.root.rglob("*.go") if not p.name.endswith("_test.go") and "vendor" not in p.parts]
        self.concurrent = any(_GOROUTINE_RE.search(t) or _PKG_VAR_RE.search(t) for t in sources) or any(t.tests.endswith(".methods") for t in self.targets)
        self.known: dict[str, set[str]] = {}  # function -> places where it panics
        self.no_slow: set[str] = set()
        self.no_memory: set[str] = set()
        self.no_race: set[str] = set()
        self.notes: list[str] = []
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
            key = f"{target.package}:{target.function}"
            entry["functions"].append(key)
            if self.concurrent and share >= 4 and key not in self.no_race:
                share -= self._fuzz(target, key, share // 2, workers, entry, race=True)
            if key not in self.broken:
                self._fuzz(target, key, max(1, share), workers, entry, race=False)
        if self.notes:
            entry["notes"] = list(self.notes)
        return entry

    def _go_test(
        self, target: GoTarget, key: str, options: list[str], *, race: bool, timeout: float, parallel: int = 1
    ) -> str:
        env = {**self.env, "KRINEON_KNOWN": f"|{'|'.join(sorted(self.known.get(key, ())))}|"}
        env["KRINEON_SLOW"] = "" if key in self.no_slow or race else "1"
        # /gc/heap/allocs:bytes is process-wide; disable during multi-worker fuzzing to avoid cross-worker false triggers.
        env["KRINEON_MEM"] = "" if key in self.no_memory or race or parallel > 1 else "1"
        env["KRINEON_CONCURRENT"] = "1" if race else ""
        command = ["go", "test", *(["-race"] if race else []), *options, f"./{target.package}"]
        if race:
            env["CGO_ENABLED"] = "1"
        return run_group(command, cwd=self.root, env=env, timeout=timeout, log_path=self.work_dir / "go-fuzz.log")[1]

    def _fuzz(self, target: GoTarget, key: str, seconds: int, workers: int, entry: dict[str, Any], *, race: bool) -> int:
        """Fuzz one function until the time is used up, past the failures that can be passed. Return the seconds used."""
        left = seconds
        par = max(1, workers)
        for _ in range(_MAX_RUNS):
            options = ["-run=^$", f"-fuzz=^{target.function}$", f"-fuzztime={left}s", "-fuzzminimizetime=3s", f"-parallel={par}"]
            log = self._go_test(target, key, options, race=race, timeout=left + 180, parallel=par)
            if race and _NO_RACE_RE.search(log):
                self.no_race.update(f"{t.package}:{t.function}" for t in self.targets)
                self.notes.append("the module starts goroutines, but Go's race detector needs a C compiler, so races were not looked for")
                return 0
            executions = max(map(int, _EXECS_RE.findall(log)), default=0)
            entry["executions"] += executions
            entry["maxCov"] = max([entry["maxCov"], *map(int, _INTERESTING_RE.findall(log))])
            left -= max([1, *(int(m or 0) * 60 + int(s) for m, s in _ELAPSED_RE.findall(log))])
            written = _CORPUS_RE.search(log)
            message, file_path, line = _classify(log, self.root)
            if not (written or (message and executions)):
                if not executions:
                    self.broken[key] = message or " ".join(log.split())[-300:]
                break
            goes_on = self._failure(target, key, log, written[1] if written else "", entry, race=race)
            if not goes_on or left < 1:
                break
        return seconds - max(0, left)

    def _failure(self, target: GoTarget, key: str, log: str, corpus: str, entry: dict[str, Any], *, race: bool) -> bool:
        """Record what went wrong. False when the function would only fail in the same way again."""
        artifact = self.root / target.package / corpus
        raw = artifact.read_bytes() if corpus and artifact.is_file() else log.encode("utf-8")
        message, file_path, line = _classify(log, self.root)
        special = "race detected" in log or "krineon: " in message or "hung or terminated" in log or not message
        if corpus and special:  # run this input alone (-parallel=1 so process-wide alloc metrics stay accurate)
            case = f"-run=^{target.function}$/^{re.escape(Path(corpus).name)}$"
            count = "-count=5" if race else "-count=1"
            again = self._go_test(target, key, [case, count, "-parallel=1", f"-timeout={_HANG_SECONDS}s"], race=race, timeout=90)
            if "krineon: " in message and not re.search(r"krineon: |test timed out", again):
                artifact.unlink(missing_ok=True)
                return True  # it was only slow or noisy because parallel workers ran alongside it
            replayed = _classify(again, self.root)
            message, file_path, line = replayed if replayed[0] else (message, file_path, line)
        artifact.unlink(missing_ok=True) if corpus else None  # Go would start the next run with it, and fail
        message = message or "the fuzzing process ended without a report"
        lead = self._lead(target, message, file_path, line, raw)
        entry["leads"].append(lead)
        if message.startswith("data race"):
            self.no_race.add(key)
            return False
        if message.startswith("krineon: slow"):
            self.no_slow.add(key)
            return True
        if message.startswith("krineon: memory"):
            self.no_memory.add(key)
            return True
        place = f"{self.root / file_path}:{line}"
        if message.startswith("panic: ") and "test timed out" not in message and file_path and place not in self.known.setdefault(key, set()):
            self.known[key].add(place)
            return True
        self.broken[key] = message
        return False

    def _lead(self, target: GoTarget, message: str, file_path: str, line: int, raw: bytes) -> dict[str, Any]:
        what = target.tests or target.function
        slow = "slow input" in message or "test timed out" in message
        costly = slow or "memory-heavy input" in message
        race = message == "data race"
        if "test timed out" in message:
            message = f"an input takes over {_HANG_SECONDS} seconds"
        fingerprint = re.sub(r"\b(?:0x[0-9a-f]+|\d+(?:\.\d+)?)\b", "N", message) + ("" if file_path else f":{target.package}:{what}")
        node_id = f"LEAD-GO-{hashlib.sha256(f'{file_path}:{line}:{fingerprint}'.encode()).hexdigest()[:16]}"
        payload = {
            "stage": "hunt",
            "ruleId": "go-fuzz-race" if race else "fuzz-slow-input" if slow else "fuzz-memory-heavy-input" if costly else "go-fuzz-failure",
            "oracleId": "semantic-review",
            "specId": self.spec.spec_id,
            "title": f"{what} may be open to denial of service" if costly else f"{what} fails on fuzzed input",
            "summary": f"{target.package}: {what}: {message.removeprefix('krineon: ')}",
            "filePath": file_path or None,
            "startLine": line or None,
            "function": what,
            "priority": 65 if costly else 75 if race else 70,
            "nextStep": "check what the value decides, such as a balance or a permission, and race two requests on it with web-race"
            if race
            else "check that the size limit in front of it lets this input through, then prove the effect on a server with web-dos"
            if costly
            else "show who can send this input, then prove the effect: web-dos if it ends a server",
        }
        blob = self.store.put_blob(raw)
        self.store.upsert_node(node_id, "lead", fingerprint=node_id, payload=payload, blob_sha256=blob)
        return {"leadId": node_id, "summary": payload["summary"], "filePath": file_path, "startLine": line, "inputSha256": blob}
