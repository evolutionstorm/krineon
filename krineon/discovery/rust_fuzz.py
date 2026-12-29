"""Rust fuzzing in ``hunt``: the project's own ``cargo-fuzz`` targets, and generated ones.

Every target is built with AddressSanitizer, debug assertions and overflow checks, which is what
``cargo-fuzz`` does by default. A crash is replayed once and recorded as a *lead* with its input,
never as a verdict: most of them are panics, and whether a panic matters depends on who can send
the input.

A target is generated for a public function that takes at least one ``&[u8]``, ``&str``, ``Read`` or
similar and otherwise only plain values, for a ``FromStr`` and for a ``TryFrom<&[u8]>``. Each one is a
program of its own, so that one which does not compile costs nothing but itself.

A type gets one program for its methods: the input picks a constructor and then up to 32 calls with
their arguments, all on the same object. Methods that are documented to panic are left out.

Nothing is downloaded: crates come from the local cargo cache. Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import tomllib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from krineon.discovery.cleanroom import is_cleanroom_excluded
from krineon.discovery.corpus import load_corpus, save_corpus, write_corpus
from krineon.discovery.costly import CostlyInputs, libfuzzer_replay, memory_pass
from krineon.discovery.fuzz_build import fuzz_env, run_group
from krineon.kernel import IngressSpec, OracleId, ProofKernel, TargetKind, TargetSpec, VerdictStatus
from krineon.store import CampaignStore

# How a parameter is filled: (type that the fuzzer makes, expression that turns ``{}`` into the argument).
_INPUTS = {
    "&[u8]": ("&[u8]", "{}"), "&str": ("&str", "{}"), "String": ("String", "{}"), "Vec<u8>": ("Vec<u8>", "{}"), "&Vec<u8>": ("Vec<u8>", "&{}"),
    "&String": ("String", "&{}"), "implRead": ("&[u8]", "{}"), "implBufRead": ("&[u8]", "{}"), "&mutimplRead": ("&[u8]", "&mut {{ {} }}"),
    "implAsRef<[u8]>": ("&[u8]", "{}"), "implAsRef<str>": ("&str", "{}"), "implInto<String>": ("&str", "{}"), "implInto<Vec<u8>>": ("&[u8]", "{}"),
    "&mut&[u8]": ("&[u8]", "&mut {{ {} }}"), "Option<&str>": ("Option<&str>", "{}"), "Option<&[u8]>": ("Option<&[u8]>", "{}"),
}  # fmt: skip
_PLAIN = frozenset("bool char u8 u16 u32 u64 u128 usize i8 i16 i32 i64 i128 isize f32 f64".split())
_NOISE_RE = re.compile(r"""//[^\n]*|/\*.*?\*/|b?r(#*)".*?"\1|b?"(?:\\.|[^"\\])*"|b?'(?:\\[^\n]{1,8}?|[^'\\\n])'""", re.DOTALL)
_FN_RE = re.compile(r"(?m)^([ \t]*)pub\s+(?:const\s+)?fn\s+(\w+)\s*(<(?:[^<>()]|<[^<>()]*>)*>)?\s*\(")
_IMPL_RE = re.compile(r"(?m)^[ \t]*impl(\s*<[^{};]*?>)?\s+(?:(FromStr|(?:\w+::)+FromStr|TryFrom\s*<\s*&\s*(?:'\w+\s+)?(?:\[u8\]|str)\s*>)\s+for\s+)?(\w+)(?:<\s*'\w+\s*>)?\s*(?:where[^{};]*)?\{")
_TYPE_RE = re.compile(r"(?m)^[ \t]*pub\s+(?:struct|enum)\s+(\w+)")
_DEFAULT_RE = re.compile(r"(?m)^[ \t]*impl\s+(?:\w+::)*Default\s+for\s+(\w+)\s*\{|#\[derive\([^)]*\bDefault\b[^)]*\)\]\s*(?:#\[[^\n]*\]\s*)*pub\s+struct\s+(\w+)\s*[{;(]")
_MOD_RE = re.compile(r"(?m)^[ \t]*pub\s+mod\s+(\w+)\s*([;{])")
_USE_RE = re.compile(r"(?m)^[ \t]*pub\s+use\s+(?:self::|crate::)?(\w+)::(\*|\w+|\{[^{};]*\})\s*;")
_PRIVATE_MOD_RE = re.compile(r"(?m)^[ \t]*(?:(?:pub\([^)]*\)\s+)?mod\s+\w+|macro_rules!\s*\w+)\s*\{")
# Functions that touch the machine make bad fuzz targets.
_SKIP_RE = re.compile(r"(?:^|_)(?:open|exec|execute|run|remove|delete|write|save|listen|bind|dial|connect|serve|spawn|file|dir|path|command|panic|exit|kill|main|env)(?:_|$)")
# A size that the caller chooses is not an input, and a huge one is the caller's mistake.
_SIZE_RE = re.compile(r"capacity|reserve|resize|alloc|repeat|fill")
_PANICS_RE = re.compile(r"///[ \t]*#+[ \t]*Panics\b")
_PANIC_RE = re.compile(r"^thread '[^\n]*' (?:\(\d+\) )?panicked at ([^\n]*?):(\d+):\d+:\n(.*?)\n(?:stack backtrace:|note: |==\d+==|\n)", re.MULTILINE | re.DOTALL)
_OLD_PANIC_RE = re.compile(r"^thread '[^\n]*' panicked at '(.*?)', ([^\s:]+):(\d+):\d+$", re.MULTILINE | re.DOTALL)
_FAULT_RE = re.compile(r"(?:ERROR:\s*(AddressSanitizer|MemorySanitizer|ThreadSanitizer):\s*([\w-]+)|WARNING:\s*(ThreadSanitizer):\s*([^\n(]+))")
_FRAME_RE = re.compile(r"^\s+(?:at |#\d+ 0x[0-9a-f]+ in .*? )(\S+\.rs):(\d+)", re.MULTILINE)
_COV_RE = re.compile(r"\bcov:\s*(\d+)\b")
_EXECS_RE = re.compile(r"^#(\d+)[:\s]", re.MULTILINE)
_CARGO_BUILD_RE = re.compile(r"(?:^|[/\s;&|])cargo\s+(?:build|test|fuzz|run|check)\b")
_C_BUILD_RE = re.compile(
    r"(?:^|[/\s;&|:=}-])(?:clang|gcc|cc|g\+\+|c\+\+|clang\+\+)(?:-\d+)?(?:\s|$|[}\"'/])"
    r"|\$\{(?:CC|CXX)\b"
    r"|\b(?:cmake|meson|ninja|autoreconf|autoconf|automake|scons|krineon-harness|krineon_harness\.(?:c|cpp))\b"
    r"|(?:^|[/\s;&|])\./configure\b"
    r"|(?:^|[/\s;&|])go\s+(?:build|test|install|run)\b"
    r"|(?:^|[\s\"'/])[^\s\"']+\.(?:c|cc|cpp|cxx)\b",
    re.IGNORECASE,
)
_MAKE_BUILD_RE = re.compile(r"(?:^|[/\s;&|])g?make(?:\s|$)")
_FUZZ_DIR = "krineon-fuzz"
_MAX_REPLAYS = 40
_MAX_REPAIRS = 4

_RUST_HARNESS_BUILD_SCRIPT = (
    'set -e\n'
    'SRC="$1"; OUT="$2"; FUZZ_REL="$3"; TARGET="$4"; RS_B64="$5"; TOML_B64="$6"; LOCK_B64="$7"; SAN="$8"; CARGO="$9"\n'
    'shift 9; TOOLCHAIN="$1"; TOOLS_PATH="$2"\n'
    'CARGO_DIR=$(dirname "$CARGO")\n'
    'if [ -n "$TOOLS_PATH" ]; then export PATH="$TOOLS_PATH:$PATH"; fi\n'
    'if [ -n "$CARGO_DIR" ] && [ "$CARGO_DIR" != "." ]; then export PATH="$CARGO_DIR:$PATH"; fi\n'
    'FDIR="$SRC/$FUZZ_REL"\n'
    'mkdir -p "$FDIR/fuzz_targets"\n'
    'if [ -n "$RS_B64" ]; then printf "%s" "$RS_B64" | base64 -d > "$FDIR/fuzz_targets/$TARGET.rs"; fi\n'
    'if [ -n "$TOML_B64" ]; then printf "%s" "$TOML_B64" | base64 -d > "$FDIR/Cargo.toml"; fi\n'
    'if [ -n "$LOCK_B64" ]; then\n'
    '  printf "%s" "$LOCK_B64" | base64 -d > "$FDIR/Cargo.lock"\n'
    'elif [ ! -f "$FDIR/Cargo.lock" ] && [ -f "$SRC/Cargo.lock" ]; then\n'
    '  cp "$SRC/Cargo.lock" "$FDIR/Cargo.lock"\n'
    'fi\n'
    'export CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0\n'
    'if [ -n "$TOOLCHAIN" ]; then export RUSTUP_TOOLCHAIN="$TOOLCHAIN"; fi\n'
    'if [ -n "$SAN" ]; then\n'
    '  "$CARGO" fuzz build --sanitizer="$SAN" --fuzz-dir "$FDIR" --target-dir "$OUT/cargo-target" "$TARGET"\n'
    'else\n'
    '  "$CARGO" fuzz build --fuzz-dir "$FDIR" --target-dir "$OUT/cargo-target" "$TARGET"\n'
    'fi\n'
    'BIN=$(find "$OUT/cargo-target" -path "*/release/$TARGET" -type f | head -n 1)\n'
    'test -n "$BIN" && cp "$BIN" "$OUT/target" && chmod +x "$OUT/target"\n'
)


@dataclass(frozen=True)
class RustTools:
    cargo: str
    path: str  # PATH with the folder that has cargo and cargo-fuzz
    toolchain: str


@dataclass(frozen=True)
class RustTarget:
    fuzz_dir: str  # folder of the fuzz crate inside the source
    name: str
    tests: str = ""  # the public function a generated target calls, or ""
    may_panic: bool = False  # its documentation says so
    generated: bool = False

    @property
    def key(self) -> str:
        return f"{self.fuzz_dir}:{self.name}"


def _nightly(listing: str) -> str:
    """The rolling nightly toolchain when it is installed, else the newest dated one."""
    names = [line.split()[0] for line in listing.splitlines() if line.startswith("nightly")]
    rolling = [name for name in names if not re.match(r"nightly-\d{4}-", name)]
    return (rolling or sorted(names, reverse=True) or [""])[0]


def rust_tools() -> tuple[RustTools | None, str]:
    """What is needed to run cargo-fuzz, or the reason why it cannot run."""
    path = os.pathsep.join([os.environ.get("PATH", os.defpath), str(Path.home() / ".cargo" / "bin")])
    found = {name: shutil.which(name, path=path) for name in ("cargo", "cargo-fuzz", "rustup")}
    missing = [name for name, where in found.items() if not where]
    if missing:
        return None, f"Rust fuzzing needs {' and '.join(missing)}"
    try:
        listing = subprocess.run([str(found["rustup"]), "toolchain", "list"], capture_output=True, text=True, timeout=20, check=False).stdout
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, f"rustup did not answer: {exc}"
    if not (toolchain := _nightly(listing)):
        return None, "Rust fuzzing needs a nightly toolchain (rustup toolchain install nightly)"
    proxies = str(Path(str(found["rustup"])).parent)  # the cargo beside rustup is the one that can switch to nightly
    path = os.pathsep.join([proxies, path])
    return RustTools(str(shutil.which("cargo", path=path)), path, toolchain), ""


def is_rust_target(spec: TargetSpec) -> bool:
    """A Rust source tree, unless the target itself is built with a C/C++ compiler or non-Rust harness."""
    if spec.kind != TargetKind.GIT_BUILD:
        return False
    root = Path(spec.source_uri)
    if not (root / "Cargo.toml").is_file():
        return False
    harness_meta = spec.metadata.get("harness")
    if isinstance(harness_meta, dict) and harness_meta.get("language") != "rust":
        return False
    command = " ".join(map(str, spec.build_command or ()))
    if _CARGO_BUILD_RE.search(command):
        return True
    if _C_BUILD_RE.search(command):
        return False
    if _MAKE_BUILD_RE.search(command):
        makefile = next((root / name for name in ("Makefile", "GNUmakefile", "makefile") if (root / name).is_file()), None)
        if makefile is None:
            return False
        try:
            mtext = makefile.read_text(encoding="utf-8", errors="replace")[:65536]
        except OSError:
            return False
        if not _CARGO_BUILD_RE.search(mtext):
            return False
    return True


def _split(raw: str) -> list[str]:
    """Split parameters at the commas that are not inside brackets."""
    parts, depth, start = [], 0, 0
    for at, char in enumerate(raw):
        depth += (char in "(<[") - (char in ")>]")
        if char == "," and depth == 0:
            parts.append(raw[start:at])
            start = at + 1
    return [part.strip() for part in [*parts, raw[start:]] if part.strip()]


def _types(raw: str, generics: str = "") -> list[str] | None:
    """Parameter types in order and without spaces, or None when one of them is not understood."""
    bounds = {name: f"impl{bound}" for name, bound in re.findall(r"(\w+)\s*:\s*([\w:]+(?:<[^<>]*>)?)", generics)}
    types: list[str] = []
    for part in _split(raw):
        kind = re.sub(r"\s", "", re.sub(r"'\w+\s*|\bmut\s+(?=\w+\s*:)", "", part.partition(":")[2]))
        by_reference = "&mut" if kind.startswith("&mut") else ""
        kind = by_reference + bounds.get(kind[len(by_reference) :], kind[len(by_reference) :])
        kind = re.sub(r"\b(impl)?(?:\w+::)+", r"\1", kind)
        if kind not in _PLAIN and kind not in _INPUTS:
            return None
        types.append(kind)
    return types


def _parameters(raw: str, generics: str = "") -> list[str] | None:
    """The same, for a function that is worth fuzzing on its own: one parameter has to be free-form input."""
    types = _types(raw, generics)
    return types if types and _INPUTS.keys() & set(types) else None


def _program(call: str, types: list[str]) -> str:
    made = [_INPUTS.get(kind, (kind, "{}")) for kind in types]
    args = ", ".join(form.format(f"a{i}") for i, (_, form) in enumerate(made))
    if len(made) == 1:
        head = f"a0: {made[0][0]}"
        body = f"let _ = {call.format(args)};"
    else:
        head = f"input: ({', '.join(kind for kind, _ in made)})"
        body = f"let ({', '.join(f'a{i}' for i in range(len(made)))}) = input;\n    let _ = {call.format(args)};"
    return f"#![no_main]\nlibfuzzer_sys::fuzz_target!(|{head}| {{\n    {body}\n}});\n"


def _object_program(makers: list[tuple[str, list[str]]], methods: list[tuple[str, list[str]]]) -> str:
    """A program that makes one object and calls the methods that the input picks."""

    def _step(call: str, types: list[str], *, small: bool = False) -> str:
        made = [_INPUTS.get(kind, (kind, "{} % 4096" if small and kind == "usize" else "{}")) for kind in types]
        filled = call.format(", ".join(form.format(f"a{i}") for i, (_, form) in enumerate(made)))
        if not made:
            return f"{{ {filled} }}"
        names, kinds = "".join(f"a{i}, " for i in range(len(made))), "".join(f"{kind}, " for kind, _ in made)
        return f"match u.arbitrary::<({kinds})>() {{ Ok(({names})) => {{ {filled} }} Err(_) => return }}"

    def _pick(steps: list[str], indent: str) -> str:
        arms = "".join(f"\n{indent}    {i if i < len(steps) - 1 else '_'} => {step}," for i, step in enumerate(steps))
        return f"match u.arbitrary::<u8>().unwrap_or(0) % {len(steps)} {{{arms}\n{indent}}}"

    make = _pick([_step(call, types, small=True) for call, types in makers], "    ")
    steps = _pick([_step(f"let _ = it.{name}({{}});", types, small=bool(_SIZE_RE.search(name))) for name, types in methods], "        ")
    return (
        "#![no_main]\n#![allow(unused_mut, unused_variables, unused_must_use, unreachable_patterns, clippy::all)]\n"
        "libfuzzer_sys::fuzz_target!(|data: &[u8]| {\n    let mut u = libfuzzer_sys::arbitrary::Unstructured::new(data);\n"
        f"    let made = {make};\n    let Some(mut it) = made else {{ return }};\n"
        f"    for _ in 0..32 {{\n        if u.is_empty() {{ return }}\n        {steps}\n    }}\n}});\n"
    )


def _deep_object_program(
    makers: list[tuple[str, list[str]]],
    methods: list[tuple[str, str, list[str], str]],
    child_methods: dict[str, list[tuple[str, list[str]]]] | None = None,
    *,
    catch_panics: bool = False,
) -> str:
    """2-slot stateful Rust fuzz target supporting &Self pairs, consuming self, # Panics, and returned child handles."""
    child_methods = child_methods or {}

    def _step(call: str, types: list[str], *, small: bool = False) -> str:
        made = [_INPUTS.get(kind, (kind, "{} % 4096" if small and kind == "usize" else "{}")) for kind in types]
        filled = call.format(", ".join(form.format(f"a{i}") for i, (_, form) in enumerate(made)))
        if not made:
            return f"{{ {filled} }}"
        names, kinds = "".join(f"a{i}, " for i in range(len(made))), "".join(f"{kind}, " for kind, _ in made)
        return f"match u.arbitrary::<({kinds})>() {{ Ok(({names})) => {{ {filled} }} Err(_) => return }}"

    def _pick(steps: list[str], indent: str) -> str:
        arms = "".join(f"\n{indent}    {i if i < len(steps) - 1 else '_'} => {step}," for i, step in enumerate(steps))
        return f"match u.arbitrary::<u8>().unwrap_or(0) % {len(steps)} {{{arms}\n{indent}}}"

    make_arms = [_step(call, types, small=True) for call, types in makers]
    make_expr = _pick(make_arms, "        ")
    child_types = sorted({ret for _, _, _, ret in methods if ret and ret in child_methods})
    child_decls = "\n".join(f"    let mut child_{idx}: Option<{ct}> = None;" for idx, ct in enumerate(child_types))
    child_idx = {ct: idx for idx, ct in enumerate(child_types)}

    arms: list[str] = [f"{{ if slots[s].is_none() {{ slots[s] = {make_expr}; }} }}"]
    for mode, name, types, ret_child in methods:
        small = bool(_SIZE_RE.search(name))
        if mode == "ref":
            if ret_child and ret_child in child_idx:
                ci = child_idx[ret_child]
                call = f"if let Some(it) = slots[s].as_mut() {{{{ child_{ci} = Some(it.{name}({{}})); }}}}"
            else:
                call = f"if let Some(it) = slots[s].as_mut() {{{{ let _ = it.{name}({{}}); }}}}"
            arms.append(_step(call, types, small=small))
        elif mode == "ref_opt_child" and ret_child in child_idx:
            ci = child_idx[ret_child]
            call = f"if let Some(it) = slots[s].as_mut() {{{{ if let Some(ch) = it.{name}({{}}) {{{{ child_{ci} = Some(ch); }}}} }}}}"
            arms.append(_step(call, types, small=small))
        elif mode == "ref_res_child" and ret_child in child_idx:
            ci = child_idx[ret_child]
            call = f"if let Some(it) = slots[s].as_mut() {{{{ if let Ok(ch) = it.{name}({{}}) {{{{ child_{ci} = Some(ch); }}}} }}}}"
            arms.append(_step(call, types, small=small))
        elif mode == "consume":
            call = f"if let Some(it) = slots[s].take() {{{{ let _ = it.{name}({{}}); }}}}"
            arms.append(_step(call, types, small=small))
        elif mode == "pair_ref":
            call = (
                "let (left, right) = slots.split_at_mut(1); "
                "let (a, b) = if s == 0 {{ (&mut left[0], &right[0]) }} else {{ (&mut right[0], &left[0]) }}; "
                f"if let (Some(it), Some(other)) = (a.as_mut(), b.as_ref()) {{{{ let _ = it.{name}(other"
                + (", {}" if types else "")
                + "); }}"
            )
            arms.append(_step(call, types, small=small))
    for ct, ci in child_idx.items():
        for cname, ctypes in child_methods.get(ct, [])[:8]:
            call = f"if let Some(ch) = child_{ci}.as_mut() {{{{ let _ = ch.{cname}({{}}); }}}}"
            arms.append(_step(call, ctypes, small=bool(_SIZE_RE.search(cname))))

    body_pick = _pick(arms, "            " if catch_panics else "        ")
    step_body = (
        f"        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {{\n            {body_pick}\n        }}));"
        if catch_panics
        else f"        {body_pick}"
    )
    return (
        "#![no_main]\n#![allow(unused_mut, unused_variables, unused_must_use, unreachable_patterns, clippy::all)]\n"
        "libfuzzer_sys::fuzz_target!(|data: &[u8]| {\n"
        "    let mut u = libfuzzer_sys::arbitrary::Unstructured::new(data);\n"
        "    let mut slots = [None, None];\n"
        f"{child_decls}\n"
        f"    slots[0] = {make_expr};\n"
        "    if slots[0].is_none() { return; }\n"
        "    for _ in 0..48 {\n"
        "        if u.is_empty() { return; }\n"
        "        let s = (u.arbitrary::<u8>().unwrap_or(0) & 1) as usize;\n"
        f"{step_body}\n"
        "    }\n"
        "});\n"
    )


def _threaded_object_program(
    makers: list[tuple[str, list[str]]],
    shared_methods: list[tuple[str, list[str]]],
) -> str:
    """2-thread Arc + Barrier Rust fuzz target calling &self methods concurrently to expose Send/Sync UB."""

    def _step(call: str, types: list[str], *, small: bool = False) -> str:
        made = [_INPUTS.get(kind, (kind, "{} % 4096" if small and kind == "usize" else "{}")) for kind in types]
        filled = call.format(", ".join(form.format(f"a{i}") for i, (_, form) in enumerate(made)))
        if not made:
            return f"{{ {filled} }}"
        names, kinds = "".join(f"a{i}, " for i in range(len(made))), "".join(f"{kind}, " for kind, _ in made)
        return f"match u.arbitrary::<({kinds})>() {{ Ok(({names})) => {{ {filled} }} Err(_) => return }}"

    def _pick(steps: list[str], indent: str) -> str:
        arms = "".join(f"\n{indent}    {i if i < len(steps) - 1 else '_'} => {step}," for i, step in enumerate(steps))
        return f"match u.arbitrary::<u8>().unwrap_or(0) % {len(steps)} {{{arms}\n{indent}}}"

    make = _pick([_step(call, types, small=True) for call, types in makers], "    ")
    op_steps = [
        _step(f"let _ = shared.{name}({{}});", types, small=bool(_SIZE_RE.search(name))) for name, types in shared_methods
    ]
    op_steps.append("{ let _alias = std::sync::Arc::clone(&shared); drop(_alias); }")
    body = _pick(op_steps, "                ")
    return (
        "#![no_main]\n#![allow(unused_mut, unused_variables, unused_must_use, unreachable_patterns, clippy::all)]\n"
        "libfuzzer_sys::fuzz_target!(|data: &[u8]| {\n"
        "    if data.len() < 4 { return; }\n"
        "    let mut u = libfuzzer_sys::arbitrary::Unstructured::new(&data[..data.len().min(64)]);\n"
        f"    let Some(obj) = ({make}) else {{ return }};\n"
        "    let shared = std::sync::Arc::new(obj);\n"
        "    let barrier = std::sync::Barrier::new(2);\n"
        "    let mid = data.len() / 2;\n"
        "    std::thread::scope(|sc| {\n"
        "        for slice in [&data[..mid], &data[mid..]] {\n"
        "            let shared = std::sync::Arc::clone(&shared);\n"
        "            let barrier = &barrier;\n"
        "            sc.spawn(move || {\n"
        "                barrier.wait();\n"
        "                let mut u = libfuzzer_sys::arbitrary::Unstructured::new(slice);\n"
        "                for _ in 0..24 {\n"
        "                    if u.is_empty() { return; }\n"
        "                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {\n"
        f"                        {body}\n"
        "                    }));\n"
        "                }\n"
        "            });\n"
        "        }\n"
        "    });\n"
        "});\n"
    )


def _threaded_objects(source: str, module: str) -> Iterator[tuple[str, str, str]]:
    """Generate 2-thread concurrent &self targets for public types that expose shared-reference methods."""
    text = _NOISE_RE.sub(lambda m: re.sub(r"[^\n]", " ", m[0]), source)
    hidden = [(start, end) for start, end, _ in _spans(text, _PRIVATE_MOD_RE)]
    inner = [(start, end, m[1]) for start, end, m in _spans(text, _MOD_RE) if m[2] == "{"]
    impls = _spans(text, _IMPL_RE)
    public_types = list(dict.fromkeys(_TYPE_RE.findall(text)))

    for kind in public_types:
        blocks = [(start, end, m) for start, end, m in impls if m[3] == kind and not re.search(r"[A-Z]", m[1] or "")]
        blocks = [b for b in blocks if not any(start < b[0] < end for start, end in hidden)]
        if not blocks:
            continue
        path = module + "".join(f"::{name}" for start, end, name in inner if start < blocks[0][0] < end) + f"::{kind}"
        makers: list[tuple[str, list[str]]] = []
        shared_methods: list[tuple[str, list[str]]] = []
        if any(kind in pair for pair in _DEFAULT_RE.findall(text)):
            makers.append((f"Some(<{path} as Default>::default())", []))
        for start, end, block in blocks:
            if block[2]:
                continue
            for match in _FN_RE.finditer(text, start, end):
                close = _closing(text, match.end() - 1)
                raw, name = text[match.end() : close], match[2]
                if _SKIP_RE.search(name):
                    continue
                receiver = re.match(r"\s*(&\s*(?:'\w+\s+)?(?:mut\s+)?)?(?:mut\s+)?self\s*(,|$)", raw)
                rest_raw = raw[receiver.end() :] if receiver else raw
                result = re.sub(r"\s|<'\w+>", "", re.split(r"[{;]|\bwhere\b", text[close + 1 :], maxsplit=1)[0]).removeprefix("->")
                if not receiver:
                    types = _types(rest_raw, match[3] or "")
                    if types is not None:
                        form = re.fullmatch(rf"(?:(?:\w+::)*(Option|Result)<)?(?:Self|{kind})(?:,.*)?>?", result)
                        if form:
                            before, after = {"Result": ("", ".ok()"), "Option": ("", "")}.get(form[1] or "", ("Some(", ")"))
                            makers.append((f"{before}{path}::{name}({{}}){after}", types))
                    continue
                # Only immutable `&self` methods can be called concurrently across threads via Arc<T>.
                if receiver[1] and "mut" not in receiver[1]:
                    types = _types(rest_raw, match[3] or "")
                    if types is not None:
                        shared_methods.append((name, types))
        if makers and shared_methods:
            yield f"{kind}::threaded_methods", _threaded_object_program(makers[:8], shared_methods[:32]), path


def _leave_out(program: Path, log: str) -> bool:
    """Empty the calls of a generated program that the compiler refused. False when that would not help."""
    lines = program.read_text(encoding="utf-8").split("\n")
    errors = re.findall(rf"^error[^\n]*\n(?:[^\n]*\n)??\s*--> [^\n]*{re.escape(program.name)}:(\d+):", log, re.MULTILINE)
    changed = False
    for number in {int(n) - 1 for n in errors}:
        if arm := re.match(r"(\s*(?:\d+|_) => )(?!\{\},|return,)", lines[number] if number < len(lines) else ""):
            is_stmt = any(tok in lines[number] for tok in ("let _ = it.", "slots[s]", "child_", "split_at_mut"))
            lines[number] = arm[1] + ("{}," if is_stmt else "return,")
            changed = True
    program.write_text("\n".join(lines), encoding="utf-8")
    return changed


def _spans(text: str, pattern: re.Pattern[str]) -> list[tuple[int, int, re.Match[str]]]:
    """Where the block of every match starts and ends."""
    found = []
    for match in pattern.finditer(text):
        depth, end = 0, len(text)
        for brace in re.finditer(r"[{}]", text[match.end() - 1 :]):
            depth += 1 if brace[0] == "{" else -1
            if depth == 0:
                end = match.end() - 1 + brace.start()
                break
        found.append((match.end() - 1, end, match))
    return found


def _objects(source: str, module: str) -> Iterator[tuple[str, str, str]]:
    """``(name, program, path)`` for every public type that can be made and has methods to call."""
    text = _NOISE_RE.sub(lambda m: re.sub(r"[^\n]", " ", m[0]), source)
    hidden = [(start, end) for start, end, _ in _spans(text, _PRIVATE_MOD_RE)]
    inner = [(start, end, m[1]) for start, end, m in _spans(text, _MOD_RE) if m[2] == "{"]
    impls = _spans(text, _IMPL_RE)
    for kind in dict.fromkeys(_TYPE_RE.findall(text)):
        blocks = [(start, end, m) for start, end, m in impls if m[3] == kind and not re.search(r"[A-Z]", m[1] or "")]
        blocks = [b for b in blocks if not any(start < b[0] < end for start, end in hidden)]
        if not blocks:
            continue
        path = module + "".join(f"::{name}" for start, end, name in inner if start < blocks[0][0] < end) + f"::{kind}"
        makers: list[tuple[str, list[str]]] = []
        methods: list[tuple[str, list[str]]] = []
        if any(kind in pair for pair in _DEFAULT_RE.findall(text)):
            makers.append((f"Some(<{path} as Default>::default())", []))
        for start, end, block in blocks:
            if block[2]:
                if "FromStr" in block[2]:
                    makers.append((f"<{path} as std::str::FromStr>::from_str({{}}).ok()", ["&str"]))
                else:
                    makers.append((f"{path}::try_from({{}}).ok()", ["&str" if "str" in block[2] else "&[u8]"]))
                continue
            for match in _FN_RE.finditer(text, start, end):
                close = _closing(text, match.end() - 1)
                raw, name = text[match.end() : close], match[2]
                receiver = re.match(r"\s*(&\s*(?:'\w+\s+)?(?:mut\s+)?)?(?:mut\s+)?self\s*(,|$)", raw)
                types = _types(raw[receiver.end() :] if receiver else raw, match[3] or "")
                if types is None or _SKIP_RE.search(name) or _PANICS_RE.search(_notes(source, match.start())):
                    continue
                if receiver:
                    if receiver[1]:
                        methods.append((name, types))
                    continue
                result = re.sub(r"\s|<'\w+>", "", re.split(r"[{;]|\bwhere\b", text[close + 1 :], maxsplit=1)[0]).removeprefix("->")
                form = re.fullmatch(rf"(?:(?:\w+::)*(Option|Result)<)?(?:Self|{kind})(?:,.*)?>?", result)
                if form:
                    before, after = {"Result": ("", ".ok()"), "Option": ("", "")}.get(form[1] or "", ("Some(", ")"))
                    makers.append((f"{before}{path}::{name}({{}}){after}", types))
        free = any(_INPUTS.keys() & set(types) for _, types in [*makers, *methods])
        if makers and methods and free:
            yield f"{kind}::methods", _object_program(makers[:16], methods[:64]), path


def _collect_type_index(source: str, module: str) -> tuple[dict[str, str], dict[str, list[tuple[str, list[str]]]]]:
    """Collect public type paths and callable &self/&mut self methods across one Rust source file."""
    text = _NOISE_RE.sub(lambda m: re.sub(r"[^\n]", " ", m[0]), source)
    hidden = [(start, end) for start, end, _ in _spans(text, _PRIVATE_MOD_RE)]
    inner = [(start, end, m[1]) for start, end, m in _spans(text, _MOD_RE) if m[2] == "{"]
    impls = _spans(text, _IMPL_RE)
    public_types = list(dict.fromkeys(_TYPE_RE.findall(text)))

    child_methods: dict[str, list[tuple[str, list[str]]]] = {}
    type_paths: dict[str, str] = {}
    for kind in public_types:
        blocks = [(start, end, m) for start, end, m in impls if m[3] == kind and not re.search(r"[A-Z]", m[1] or "")]
        blocks = [b for b in blocks if not any(start < b[0] < end for start, end in hidden)]
        if not blocks:
            continue
        path = module + "".join(f"::{name}" for start, end, name in inner if start < blocks[0][0] < end) + f"::{kind}"
        type_paths[kind] = path
        cm: list[tuple[str, list[str]]] = []
        for start, end, block in blocks:
            if block[2]:
                continue
            for match in _FN_RE.finditer(text, start, end):
                close = _closing(text, match.end() - 1)
                raw, name = text[match.end() : close], match[2]
                rec = re.match(r"\s*(&\s*(?:'\w+\s+)?(?:mut\s+)?)?(?:mut\s+)?self\s*(,|$)", raw)
                if not rec or not rec[1] or _SKIP_RE.search(name):
                    continue
                types = _types(raw[rec.end() :], match[3] or "")
                if types is not None:
                    cm.append((name, types))
        if cm:
            child_methods[path] = cm
    return type_paths, child_methods


def _deep_objects(
    source: str,
    module: str,
    *,
    crate_types: dict[str, str] | None = None,
    crate_child_methods: dict[str, list[tuple[str, list[str]]]] | None = None,
) -> Iterator[tuple[str, str, str]]:
    """Deep 2-slot targets split cleanly between non-panicking methods and catch_unwind-wrapped # Panics methods."""
    text = _NOISE_RE.sub(lambda m: re.sub(r"[^\n]", " ", m[0]), source)
    hidden = [(start, end) for start, end, _ in _spans(text, _PRIVATE_MOD_RE)]
    impls = _spans(text, _IMPL_RE)
    public_types = list(dict.fromkeys(_TYPE_RE.findall(text)))

    local_types, local_child_methods = _collect_type_index(source, module)
    type_paths: dict[str, str] = {**(crate_types or {}), **local_types}
    child_methods: dict[str, list[tuple[str, list[str]]]] = {**(crate_child_methods or {}), **local_child_methods}

    for kind in public_types:
        blocks = [(start, end, m) for start, end, m in impls if m[3] == kind and not re.search(r"[A-Z]", m[1] or "")]
        blocks = [b for b in blocks if not any(start < b[0] < end for start, end in hidden)]
        if not blocks or kind not in local_types:
            continue
        path = local_types[kind]
        makers: list[tuple[str, list[str]]] = []
        clean_methods: list[tuple[str, str, list[str], str]] = []
        panic_methods: list[tuple[str, str, list[str], str]] = []
        has_clean_extra = False
        if any(kind in pair for pair in _DEFAULT_RE.findall(text)):
            makers.append((f"Some(<{path} as Default>::default())", []))
        for start, end, block in blocks:
            if block[2]:
                if "FromStr" in block[2]:
                    makers.append((f"<{path} as std::str::FromStr>::from_str({{}}).ok()", ["&str"]))
                else:
                    makers.append((f"{path}::try_from({{}}).ok()", ["&str" if "str" in block[2] else "&[u8]"]))
                continue
            for match in _FN_RE.finditer(text, start, end):
                close = _closing(text, match.end() - 1)
                raw, name = text[match.end() : close], match[2]
                if _SKIP_RE.search(name):
                    continue
                receiver = re.match(r"\s*(&\s*(?:'\w+\s+)?(?:mut\s+)?)?(?:mut\s+)?self\s*(,|$)", raw)
                rest_raw = raw[receiver.end() :] if receiver else raw
                result = re.sub(r"\s|<'\w+>", "", re.split(r"[{;]|\bwhere\b", text[close + 1 :], maxsplit=1)[0]).removeprefix("->")
                if not receiver:
                    types = _types(rest_raw, match[3] or "")
                    if types is None:
                        continue
                    form = re.fullmatch(rf"(?:(?:\w+::)*(Option|Result)<)?(?:Self|{kind})(?:,.*)?>?", result)
                    if form:
                        before, after = {"Result": ("", ".ok()"), "Option": ("", "")}.get(form[1] or "", ("Some(", ")"))
                        makers.append((f"{before}{path}::{name}({{}}){after}", types))
                    continue

                is_panicking = bool(_PANICS_RE.search(_notes(source, match.start())))
                bucket = panic_methods if is_panicking else clean_methods
                parts = _split(rest_raw)
                # Detect two-object method taking &Self / &Kind as first param
                if receiver[1] and parts:
                    first_ty = re.sub(r"\s", "", re.sub(r"'\w+\s*", "", parts[0].partition(":")[2]))
                    if first_ty in {f"&{kind}", "&Self"}:
                        tail_types = _types(", ".join(parts[1:]), match[3] or "")
                        if tail_types is not None:
                            bucket.append(("pair_ref", name, tail_types, ""))
                            if not is_panicking:
                                has_clean_extra = True
                            continue
                types = _types(rest_raw, match[3] or "")
                if types is None:
                    continue
                if not receiver[1]:
                    bucket.append(("consume", name, types, ""))
                    if not is_panicking:
                        has_clean_extra = True
                    continue
                # Check if method returns another public handle type (Parent -> Child, including cross-file)
                ret_child = ""
                mode = "ref"
                for other_kind, other_path in type_paths.items():
                    if other_kind == kind or other_path not in child_methods:
                        continue
                    cmatch = re.fullmatch(rf"(?:(?:\w+::)*(Option|Result)<)?(?:(?:\w+::)*{other_kind})(?:,.*)?>?", result)
                    if cmatch:
                        ret_child = other_path
                        mode = {"Option": "ref_opt_child", "Result": "ref_res_child"}.get(cmatch[1] or "", "ref")
                        if not is_panicking:
                            has_clean_extra = True
                        break
                bucket.append((mode, name, types, ret_child))
        if not makers:
            continue
        clean_free = any(_INPUTS.keys() & set(t) for _, t in makers) or any(_INPUTS.keys() & set(t) for _, _, t, _ in clean_methods)
        if has_clean_extra and clean_methods and clean_free:
            yield f"{kind}::deep_methods", _deep_object_program(makers[:16], clean_methods[:64], child_methods, catch_panics=False), path
        all_methods = [*clean_methods, *panic_methods]
        all_free = clean_free or any(_INPUTS.keys() & set(t) for _, _, t, _ in panic_methods)
        if panic_methods and all_free:
            yield f"{kind}::deep_methods_panics", _deep_object_program(makers[:16], all_methods[:64], child_methods, catch_panics=True), path


def _notes(source: str, at: int) -> str:
    """The documentation and attributes right above ``at``."""
    start = at = source.rfind("\n", 0, at) + 1
    while start and source[(above := source.rfind("\n", 0, start - 1) + 1) : start].lstrip().startswith(("///", "#[")):
        start = above
    return source[start:at]


def _calls(source: str, module: str) -> Iterator[tuple[str, str, list[str], bool]]:
    """``(name, call with {} for the arguments, parameter types, documented to panic)`` of one file."""
    text = _NOISE_RE.sub(lambda m: re.sub(r"[^\n]", " ", m[0]), source)
    hidden = [(start, end) for start, end, _ in _spans(text, _PRIVATE_MOD_RE)]
    inner = [(start, end, m[1]) for start, end, m in _spans(text, _MOD_RE) if m[2] == "{"]
    impls = _spans(text, _IMPL_RE)
    public = set(_TYPE_RE.findall(text))

    def _place(at: int) -> str | None:
        if any(start < at < end for start, end in hidden):
            return None
        return module + "".join(f"::{name}" for start, end, name in inner if start < at < end)

    for start, _, match in impls:
        place = _place(match.start())
        if match[2] and match[3] in public and place is not None:
            kind = "&str" if "FromStr" in match[2] or "str" in match[2] else "&[u8]"
            call = f"<{place}::{match[3]} as std::str::FromStr>::from_str({{}})" if "FromStr" in match[2] else f"{place}::{match[3]}::try_from({{}})"
            yield f"{match[3]}_{'from_str' if 'FromStr' in match[2] else 'try_from'}", call, [kind], False
    for match in _FN_RE.finditer(text):
        name, place = match[2], _place(match.start())
        close = _closing(text, match.end() - 1)
        types = _parameters(text[match.end() : close], match[3] or "")
        if place is None or types is None or _SKIP_RE.search(name):
            continue
        owner = next((m for start, end, m in impls if start < match.start() < end), None)
        if owner is not None and (owner[2] or owner[3] not in public or (owner[1] and re.search(r"[A-Z]", owner[1]))):
            continue  # a type that is private or generic
        if owner is None and match[1] and not inner:
            continue  # inside something that is not understood, such as a macro
        label = f"{owner[3]}::{name}" if owner else name
        yield label, f"{place}::{label}({{}})", types, bool(_PANICS_RE.search(_notes(source, match.start())))


def _closing(text: str, opened: int) -> int:
    depth = 0
    for match in re.finditer(r"[()]", text[opened:]):
        depth += 1 if match[0] == "(" else -1
        if depth == 0:
            return opened + match.start()
    return len(text)


def _modules(entry: Path, crate: str) -> Iterator[tuple[Path, str, frozenset[str] | None]]:
    """The files of a library that can be reached from outside, with their module path.

    Of a private module only the names that ``pub use`` passes on count: they come third, None for all.
    """
    waiting: list[tuple[Path, str, Path, frozenset[str] | None]] = [(entry, crate, entry.parent, None)]
    seen: set[Path] = set()
    while waiting:
        path, module, folder, names = waiting.pop()
        if path in seen or not path.is_file() or path.is_symlink():
            continue
        seen.add(path)
        yield path, module, names
        text = _NOISE_RE.sub(lambda m: re.sub(r"[^\n]", " ", m[0]), path.read_text(encoding="utf-8", errors="replace"))
        inside: list[tuple[str, str, frozenset[str] | None]] = []
        if names is None:
            inside = [(name, f"{module}::{name}", None) for name, end in _MOD_RE.findall(text) if end == ";"]
            for name, passed in _USE_RE.findall(text):
                words = frozenset(re.findall(r"\w+(?!\s*(?:\w|::))", re.sub(r"\w+\s+as\s+\w+", "", passed)))
                inside.append((name, module, None if passed == "*" else words))
        for name, place, only in inside:
            waiting = [(file, place, folder / name, only) for file in (folder / f"{name}.rs", folder / name / "mod.rs")] + waiting


def _manifest(path: Path) -> dict[str, Any]:
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


_LOOM_HINT_RE = re.compile(r"\b(?:Atomic(?:Bool|Usize|Isize|U8|U16|U32|U64|I8|I16|I32|I64|Ptr)|UnsafeCell|Mutex|RwLock)\b")
_DERIVE_CLONE_EQ_RE = re.compile(r"#\[derive\([^)]*\bClone\b[^)]*\bPartialEq\b|#\[derive\([^)]*\bPartialEq\b[^)]*\bClone\b")


def _rustdoc_type_str(ty: Any) -> str:
    """Convert a ``cargo rustdoc --output-format json`` type tree into a normalized Rust signature token."""
    if not isinstance(ty, dict):
        return ""
    if "primitive" in ty:
        return str(ty["primitive"])
    if "borrowed_ref" in ty and isinstance(ty["borrowed_ref"], dict):
        br = ty["borrowed_ref"]
        mut = "mut " if br.get("is_mutable") or br.get("mutable") else ""
        inner = _rustdoc_type_str(br.get("type"))
        return f"&{mut}{inner}" if inner else ""
    if "slice" in ty:
        inner = _rustdoc_type_str(ty["slice"])
        return f"[{inner}]" if inner else ""
    if "resolved_path" in ty and isinstance(ty["resolved_path"], dict):
        rp = ty["resolved_path"]
        name = str(rp.get("path") or rp.get("name") or "").split("::")[-1]
        args = rp.get("args") or {}
        if isinstance(args, dict) and isinstance(args.get("angle_bracketed"), dict):
            gargs = [
                _rustdoc_type_str(a.get("type"))
                for a in args["angle_bracketed"].get("args") or ()
                if isinstance(a, dict) and "type" in a
            ]
            gargs = [g for g in gargs if g]
            if gargs:
                return f"{name}<{','.join(gargs)}>"
        return name
    if "generic" in ty:
        return str(ty["generic"])
    return ""


def parse_rustdoc_json(doc: dict[str, Any], crate_name: str) -> list[tuple[str, str, str, bool]]:
    """Extract macro-generated functions and builder-pattern chains from parsed rustdoc JSON."""
    index = doc.get("index")
    if not isinstance(index, dict):
        return []
    out: list[tuple[str, str, str, bool]] = []
    seen: set[str] = set()
    # 1. Public free functions (including macro_rules!-generated ones invisible to regex scraping)
    for item in index.values():
        if not isinstance(item, dict) or item.get("visibility") != "public":
            continue
        inner = item.get("inner")
        if not isinstance(inner, dict):
            continue
        fn_obj = inner.get("function")
        if isinstance(fn_obj, dict) and item.get("name"):
            fname = str(item["name"])
            if _SKIP_RE.search(fname) or fname in seen:
                continue
            sig = fn_obj.get("sig") or fn_obj.get("decl") or {}
            inputs = sig.get("inputs") or []
            if not inputs:
                continue
            arg_types: list[str] = []
            call_args: list[str] = []
            has_bytes = False
            ok = True
            for i, pair in enumerate(inputs):
                if not isinstance(pair, (list, tuple)) or len(pair) != 2:
                    ok = False
                    break
                tstr = _rustdoc_type_str(pair[1]).replace(" ", "")
                if tstr in _INPUTS:
                    ft, expr = _INPUTS[tstr]
                    arg_types.append(ft)
                    call_args.append(expr.format(f"a{i}"))
                    has_bytes = True
                elif tstr in _PLAIN:
                    arg_types.append(tstr)
                    call_args.append(f"a{i}")
                else:
                    ok = False
                    break
            if ok and has_bytes:
                seen.add(fname)
                call = f"{crate_name}::{fname}({', '.join(call_args)})"
                out.append((f"rd_{fname}", _program(call, arg_types), f"{crate_name}::{fname}", False))
    # 2. Builder-pattern structs: new() -> Self, .with_*(self | &mut self, plain/bytes) -> Self, .build(self)/.parse(&self, &[u8])
    for item in index.values():
        if not isinstance(item, dict) or item.get("visibility") != "public":
            continue
        inner = item.get("inner")
        if not isinstance(inner, dict) or "struct" not in inner or not item.get("name"):
            continue
        sname = str(item["name"])
        impl_ids = (inner["struct"] or {}).get("impls") or []
        ctor_fn: str = ""
        setters: list[tuple[str, str, bool]] = []  # (name, param_ty, by_value)
        finishers: list[tuple[str, str]] = []  # (name, input_ty)
        for iid in impl_ids:
            imp = index.get(str(iid))
            if not isinstance(imp, dict):
                continue
            imp_inner = (imp.get("inner") or {}).get("impl") or {}
            if imp_inner.get("trait") is not None:
                continue
            for mid in imp_inner.get("items") or ():
                mitem = index.get(str(mid))
                if not isinstance(mitem, dict) or mitem.get("visibility") != "public":
                    continue
                mfn = (mitem.get("inner") or {}).get("function")
                mname = str(mitem.get("name") or "")
                if not isinstance(mfn, dict) or not mname or _SKIP_RE.search(mname):
                    continue
                sig = mfn.get("sig") or mfn.get("decl") or {}
                minputs = sig.get("inputs") or []
                mret = _rustdoc_type_str(sig.get("output")).replace(" ", "")
                if not minputs and mret in {"Self", sname}:
                    ctor_fn = mname
                elif len(minputs) == 2 and str(minputs[0][0]) == "self":
                    s_ty = _rustdoc_type_str(minputs[0][1]).replace(" ", "")
                    p_ty = _rustdoc_type_str(minputs[1][1]).replace(" ", "")
                    if mret in {"Self", sname, f"&mutSelf", f"&mut{sname}"} and (p_ty in _PLAIN or p_ty in {"&str", "String", "&[u8]"}):
                        setters.append((mname, p_ty, s_ty in {"Self", sname}))
                    elif p_ty in {"&[u8]", "&str"}:
                        finishers.append((mname, p_ty))
                elif len(minputs) == 1 and str(minputs[0][0]) == "self" and mname in {"build", "finish", "finalize"}:
                    finishers.append((mname, ""))
        if ctor_fn and setters and finishers:
            label = f"rd_{sname}_builder"
            if label in seen:
                continue
            seen.add(label)
            lines = [
                "#![no_main]",
                "use libfuzzer_sys::arbitrary::Unstructured;",
                "use libfuzzer_sys::fuzz_target;",
                "fuzz_target!(|data: &[u8]| {",
                "    let mut u = Unstructured::new(data);",
                f"    let mut b = {crate_name}::{sname}::{ctor_fn}();",
            ]
            for mname, p_ty, by_val in setters[:6]:
                if p_ty == "&str":
                    arg_line = 'if let Ok(v) = u.arbitrary::<String>() {'
                    val_expr = "&v"
                elif p_ty == "&[u8]":
                    arg_line = 'if let Ok(v) = u.arbitrary::<Vec<u8>>() {'
                    val_expr = "&v"
                else:
                    arg_line = f'if let Ok(v) = u.arbitrary::<{p_ty}>() {{'
                    val_expr = "v"
                if by_val:
                    lines.append(f"    if u.arbitrary::<bool>().unwrap_or(false) {{ {arg_line} b = b.{mname}({val_expr}); }} }}")
                else:
                    lines.append(f"    if u.arbitrary::<bool>().unwrap_or(false) {{ {arg_line} let _ = b.{mname}({val_expr}); }} }}")
            fin_name, fin_ty = finishers[0]
            if fin_ty == "&[u8]":
                lines.append(f"    let rest = u.take_rest(); let _ = b.{fin_name}(rest);")
            elif fin_ty == "&str":
                lines.append(f"    if let Ok(s) = std::str::from_utf8(u.take_rest()) {{ let _ = b.{fin_name}(s); }}")
            else:
                lines.append(f"    let _ = b.{fin_name}();")
            lines.append("});\n")
            out.append((label, "\n".join(lines), f"{crate_name}::{sname}", False))
    return out


def discover_rustdoc_api(
    crate_dir: Path,
    crate_name: str,
    *,
    cargo: str = "cargo",
    toolchain: str = "nightly",
    env: dict[str, str] | None = None,
    rustdoc_json: Path | None = None,
) -> list[tuple[str, str, str, bool]]:
    """Run ``cargo rustdoc --offline -- -Zunstable-options --output-format json`` (or read ``rustdoc_json``) for full API discovery."""
    json_path = rustdoc_json
    if json_path is None:
        if not shutil.which(cargo) or not toolchain:
            return []
        fuzz_root = crate_dir / _FUZZ_DIR
        fuzz_root.mkdir(parents=True, exist_ok=True)
        target_dir = fuzz_root / "rustdoc-target"
        run_env = {
            **(env or dict(os.environ)),
            "CARGO_NET_OFFLINE": "true",
            "RUSTUP_TOOLCHAIN": toolchain,
            "RUSTUP_AUTO_INSTALL": "0",
        }
        code, _ = run_group(
            [
                cargo,
                "rustdoc",
                "--offline",
                "--lib",
                "--target-dir",
                str(target_dir),
                "--",
                "-Zunstable-options",
                "--output-format",
                "json",
            ],
            cwd=crate_dir,
            env=run_env,
            timeout=60,
            log_path=fuzz_root / "rustdoc.log",
        )
        if code != 0:
            return []
        cand = target_dir / "doc" / f"{crate_name}.json"
        if not cand.is_file():
            return []
        json_path = cand
    try:
        doc = json.loads(json_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return parse_rustdoc_json(doc, crate_name) if isinstance(doc, dict) else []


def _methods_by_type(source: str) -> dict[str, list[tuple[str, str, list[str]]]]:
    """Index inherent public methods per struct as ``type_name -> [(mode, fn_name, param_types)]``."""
    text = _NOISE_RE.sub(lambda m: re.sub(r"[^\n]", " ", m[0]), source)
    hidden = [(start, end) for start, end, _ in _spans(text, _PRIVATE_MOD_RE)]
    impls = _spans(text, _IMPL_RE)
    by_type: dict[str, list[tuple[str, str, list[str]]]] = {}
    for start, end, block in impls:
        if block[2] or re.search(r"[A-Z]", block[1] or "") or any(hs < start < he for hs, he in hidden):
            continue
        kind = block[3]
        bucket = by_type.setdefault(kind, [])
        for match in _FN_RE.finditer(text, start, end):
            close = _closing(text, match.end() - 1)
            raw, name = text[match.end() : close], match[2]
            receiver = re.match(r"\s*(&\s*(?:'\w+\s+)?(?:mut\s+)?)?(?:mut\s+)?self\s*(,|$)", raw)
            rest_raw = raw[receiver.end() :] if receiver else raw
            types = _types(rest_raw, match[3] or "")
            if types is None:
                continue
            if not receiver:
                bucket.append(("ctor", name, types))
            elif receiver[1] and "mut" in receiver[1]:
                bucket.append(("mut", name, types))
            elif receiver[1]:
                bucket.append(("ref", name, types))
            else:
                bucket.append(("own", name, types))
    return by_type


_LOOM_SYNC_ITEMS = frozenset(
    {
        "Arc",
        "Mutex",
        "RwLock",
        "Condvar",
        "Barrier",
        "Once",
        "MutexGuard",
        "RwLockReadGuard",
        "RwLockWriteGuard",
        "LockResult",
        "PoisonError",
        "TryLockError",
        "TryLockResult",
        "atomic",
    }
)
_LOOM_USE_GROUP_RE = re.compile(r"\buse\s+(?:std|core|alloc)::sync::\{([^{};]*(?:\{[^{};]*\}[^{};]*)*)\}\s*;")
_LOOM_ATOMIC_PATH_RE = re.compile(r"\b(?:std|core)::sync::atomic\b")
_LOOM_SYNC_ITEM_RE = re.compile(
    r"\b(?:std|core|alloc)::sync::(Arc|Mutex|RwLock|Condvar|Barrier|Once|MutexGuard|RwLockReadGuard|RwLockWriteGuard|LockResult|PoisonError|TryLockError|TryLockResult)\b"
)
_LOOM_YIELD_RE = re.compile(r"\bstd::thread::yield_now\b")


def _split_top_rust_items(group: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in group:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            item = "".join(cur).strip()
            if item:
                parts.append(item)
            cur = []
            continue
        cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def rewrite_source_for_loom(source: str) -> tuple[str, int]:
    """Rewrite ``std::sync`` / ``core::sync`` primitives to ``loom::sync`` for disposable Loom exploration.

    Crates that already gate ``#[cfg(loom)]`` or import ``loom::sync`` are left untouched.
    """
    if "#[cfg(loom)]" in source or "loom::sync" in source:
        return source, 0
    replacements = 0

    def _rewrite_group(match: re.Match[str]) -> str:
        nonlocal replacements
        items = _split_top_rust_items(match.group(1))
        loom_items: list[str] = []
        std_items: list[str] = []
        for item in items:
            head = re.split(r"[:\s{]", item, maxsplit=1)[0].strip()
            if head in _LOOM_SYNC_ITEMS:
                loom_items.append(item)
            else:
                std_items.append(item)
        if not loom_items:
            return match.group(0)
        replacements += len(loom_items)
        out: list[str] = [f"use loom::sync::{{{', '.join(loom_items)}}};"]
        if std_items:
            out.append(f"use std::sync::{{{', '.join(std_items)}}};")
        return "\n".join(out)

    text = _LOOM_USE_GROUP_RE.sub(_rewrite_group, source)
    text, n1 = _LOOM_ATOMIC_PATH_RE.subn("loom::sync::atomic", text)
    text, n2 = _LOOM_SYNC_ITEM_RE.subn(r"loom::sync::\1", text)
    text, n3 = _LOOM_YIELD_RE.subn("loom::thread::yield_now", text)
    replacements += n1 + n2 + n3
    return text, replacements


def _find_local_loom_crate(crate_dir: Path, *, cargo_home: Path | None = None) -> Path | None:
    """Locate an offline ``loom`` crate in vendor directories or the local Cargo registry cache."""
    for candidate in (crate_dir / "vendor" / "loom", crate_dir.parent / "vendor" / "loom"):
        if (candidate / "Cargo.toml").is_file():
            return candidate.resolve()
    home = cargo_home or Path(os.environ.get("CARGO_HOME") or (Path.home() / ".cargo"))
    reg_src = home / "registry" / "src"
    if not reg_src.is_dir():
        return None
    found = sorted(
        (p for p in reg_src.glob("*/loom-*") if p.is_dir() and (p / "Cargo.toml").is_file()),
        key=lambda p: p.name,
    )
    return found[-1].resolve() if found else None


def _inject_loom_dependency(manifest_text: str, dep_line: str) -> str:
    """Ensure ``loom`` is present under ``[dependencies]`` in a disposable ``Cargo.toml`` copy."""
    dep_section = re.search(r"(?m)^\[dependencies\]\s*$", manifest_text)
    if dep_section:
        insert_at = dep_section.end()
        return manifest_text[:insert_at] + f"\n{dep_line}" + manifest_text[insert_at:]
    return manifest_text.rstrip() + f"\n\n[dependencies]\n{dep_line}\n"


def prepare_loom_crate_copy(
    crate_dir: Path,
    dst_dir: Path,
    *,
    loom_path: Path | None = None,
    cargo_home: Path | None = None,
) -> dict[str, Any]:
    """Copy a crate to ``dst_dir``, rewrite ``std::sync`` -> ``loom::sync`` in ``src/``, and wire ``loom``."""
    src_root = crate_dir.expanduser().resolve()
    dst_root = dst_dir.expanduser().resolve()
    if dst_root.exists():
        shutil.rmtree(dst_root)
    shutil.copytree(
        src_root,
        dst_root,
        ignore=shutil.ignore_patterns("target", _FUZZ_DIR, ".git", "node_modules"),
    )

    rewritten_files = 0
    total_replacements = 0
    src_dir = dst_root / "src"
    if src_dir.is_dir():
        for rs_file in sorted(src_dir.rglob("*.rs")):
            if not rs_file.is_file() or rs_file.is_symlink():
                continue
            raw = rs_file.read_text(encoding="utf-8", errors="replace")
            rewritten, count = rewrite_source_for_loom(raw)
            if count > 0:
                rs_file.write_text(rewritten, encoding="utf-8")
                rewritten_files += 1
                total_replacements += count

    manifest_path = dst_root / "Cargo.toml"
    mdata = _manifest(manifest_path) if manifest_path.is_file() else {}
    deps = mdata.get("dependencies") or {}
    dev_deps = mdata.get("dev-dependencies") or {}
    local_loom = loom_path.expanduser().resolve() if loom_path is not None else _find_local_loom_crate(src_root, cargo_home=cargo_home)
    loom_source = ""
    loom_available = False

    if "loom" in deps:
        loom_available = True
        loom_source = "crate-dependencies"
    elif "loom" in dev_deps:
        loom_available = True
        loom_source = "crate-dev-dependencies"
        if total_replacements > 0 and manifest_path.is_file():
            mtxt = manifest_path.read_text(encoding="utf-8", errors="replace")
            if local_loom is not None:
                dep_line = f'loom = {{ path = "{local_loom.as_posix()}" }}'
                (dst_root / "Cargo.lock").unlink(missing_ok=True)
            else:
                spec_val = dev_deps["loom"]
                dep_line = f'loom = "{spec_val}"' if isinstance(spec_val, str) else 'loom = "0.7"'
            manifest_path.write_text(_inject_loom_dependency(mtxt, dep_line), encoding="utf-8")
    elif local_loom is not None and manifest_path.is_file():
        mtxt = manifest_path.read_text(encoding="utf-8", errors="replace")
        dep_line = f'loom = {{ path = "{local_loom.as_posix()}" }}'
        manifest_path.write_text(_inject_loom_dependency(mtxt, dep_line), encoding="utf-8")
        (dst_root / "Cargo.lock").unlink(missing_ok=True)
        loom_available = True
        loom_source = str(local_loom)

    return {
        "ok": loom_available,
        "crateDir": str(dst_root),
        "rewrittenFiles": rewritten_files,
        "replacements": total_replacements,
        "loomSource": loom_source,
    }


def _loom_sample_arg(ty: str, variant: int) -> str | None:
    """Synthesize a small deterministic Rust expression for a Loom concurrency test parameter."""
    t = re.sub(r"\s+", "", ty)
    if t in {"u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize"}:
        return f"{1 + variant}_{t}"
    if t in {"f32", "f64"}:
        return f"{1 + variant}.0_{t}"
    if t == "bool":
        return "true" if variant == 0 else "false"
    if t == "char":
        return "'a'" if variant == 0 else "'b'"
    if t == "&str":
        return '"a"' if variant == 0 else '"b"'
    if t == "String":
        return 'String::from("a")' if variant == 0 else 'String::from("b")'
    if t == "&[u8]":
        return 'b"a".as_slice()' if variant == 0 else 'b"b".as_slice()'
    if t == "Vec<u8>":
        return "vec![1u8]" if variant == 0 else "vec![2u8]"
    opt_m = re.fullmatch(r"Option<(.+)>", t)
    if opt_m:
        inner = _loom_sample_arg(opt_m.group(1), variant)
        if inner is not None:
            return f"Some({inner})" if variant == 0 else "None"
    return None


def _loom_call_args(types: list[str], variant: int) -> str | None:
    vals: list[str] = []
    for idx, ty in enumerate(types):
        expr = _loom_sample_arg(ty, (variant + idx) % 2)
        if expr is None:
            return None
        vals.append(expr)
    return ", ".join(vals)


def build_loom_model_tests(crate_name: str, source: str, module_path: str) -> list[tuple[str, str]]:
    """Synthesize bounded ``loom::model`` exhaustive concurrency tests for Rust types using atomics/locks/UnsafeCell."""
    if not _LOOM_HINT_RE.search(source):
        return []
    clean = _NOISE_RE.sub(lambda m: re.sub(r"[^\n]", " ", m[0]), source)
    out: list[tuple[str, str]] = []
    for type_name, methods in _methods_by_type(source).items():
        if not re.search(rf"\bpub\s+struct\s+{re.escape(type_name)}\b", clean):
            continue
        ctors: list[tuple[str, str]] = []
        for m in methods:
            if m[0] != "ctor":
                continue
            args = _loom_call_args(m[2], 0)
            if args is not None:
                ctors.append((m[1], args))
        ctors.sort(key=lambda item: (bool(item[1]), item[0] != "new", item[0]))

        shared_ops: list[tuple[str, list[str]]] = []
        for m in methods:
            if m[0] != "ref" or _SKIP_RE.search(m[1]):
                continue
            if _loom_call_args(m[2], 0) is not None and _loom_call_args(m[2], 1) is not None:
                shared_ops.append((m[1], list(m[2])))
        if not ctors or not shared_ops:
            continue

        # Prefer parameterized/state-changing &self ops alongside readers so both threads perturb shared state
        shared_ops.sort(key=lambda item: (not bool(item[1]), item[0]))
        ctor_name, ctor_args = ctors[0]
        op_a_name, op_a_types = shared_ops[0]
        op_b_name, op_b_types = shared_ops[1] if len(shared_ops) > 1 else shared_ops[0]
        args_a = _loom_call_args(op_a_types, 0) or ""
        args_b = _loom_call_args(op_b_types, 1) or ""
        tpath = f"{module_path}::{type_name}"
        code = (
            f"// Auto-generated by krineon: bounded loom concurrency model for {tpath}\n"
            "#![cfg(loom)]\n"
            "#![allow(unused_imports, unused_must_use, dead_code)]\n"
            "use loom::sync::Arc;\n"
            "use loom::thread;\n\n"
            "#[test]\n"
            f"fn krineon_loom_{type_name.lower()}() {{\n"
            "    loom::model(|| {\n"
            f"        let shared = Arc::new({tpath}::{ctor_name}({ctor_args}));\n"
            "        let s1 = Arc::clone(&shared);\n"
            "        let s2 = Arc::clone(&shared);\n"
            f"        let t1 = thread::spawn(move || {{ let _ = s1.{op_a_name}({args_a}); }});\n"
            f"        let t2 = thread::spawn(move || {{ let _ = s2.{op_b_name}({args_b}); }});\n"
            "        let _ = t1.join();\n"
            "        let _ = t2.join();\n"
            "    });\n"
            "}\n"
        )
        out.append((f"{type_name.lower()}_loom", code))
    return out


def _metamorphic_objects(source: str, module: str) -> list[tuple[str, str, str]]:
    """Generate Rust streaming-vs-bulk and Clone/Serialize roundtrip metamorphic fuzz targets."""
    clean = _NOISE_RE.sub(lambda m: re.sub(r"[^\n]", " ", m[0]), source)
    out: list[tuple[str, str, str]] = []
    for type_name, methods in _methods_by_type(source).items():
        if not re.search(rf"\bpub\s+struct\s+{re.escape(type_name)}\b", clean):
            continue
        tpath = f"{module}::{type_name}"
        ctors = [m for m in methods if m[0] == "ctor" and not m[2]]
        if not ctors:
            continue
        ctor_name = ctors[0][1]
        # 1. Streaming-vs-Bulk oracle: update/feed/write(&mut self, &[u8]) + finish/finalize/digest(self | &self)
        feed_m = next((m for m in methods if m[0] == "mut" and re.match(r"^(?:feed|update|write|push|ingest|consume)$", m[1]) and m[2] == ["&[u8]"]), None)
        fin_m = next((m for m in methods if m[0] in {"ref", "own"} and re.match(r"^(?:finish|finalize|digest|result|value|checksum|hash|sum)$", m[1]) and not m[2]), None)
        if feed_m and fin_m:
            prog = (
                "#![no_main]\n"
                "use libfuzzer_sys::fuzz_target;\n"
                "fuzz_target!(|data: &[u8]| {\n"
                "    if data.is_empty() { return; }\n"
                "    let step = ((data[0] & 3) as usize) + 1;\n"
                "    let payload = if data.len() > 1 { &data[1..] } else { data };\n"
                f"    let mut a = {tpath}::{ctor_name}();\n"
                f"    let mut b = {tpath}::{ctor_name}();\n"
                f"    let _ = a.{feed_m[1]}(payload);\n"
                f"    for chunk in payload.chunks(step) {{ let _ = b.{feed_m[1]}(chunk); }}\n"
                f"    assert_eq!(a.{fin_m[1]}(), b.{fin_m[1]}(), \"streaming vs bulk divergence on {tpath}\");\n"
                "});\n"
            )
            out.append((f"{type_name}::stream_metamorphic", prog, f"{tpath}::{feed_m[1]}"))
        # 2. Clone + Serialize/Deserialize roundtrip oracle: apply(clone(s), op) == apply(from_bytes(to_bytes(s)), op)
        ser_m = next((m for m in methods if m[0] == "ref" and m[1] in {"to_bytes", "encode", "serialize"} and not m[2]), None)
        deser_m = next((m for m in methods if m[0] == "ctor" and m[1] in {"from_bytes", "decode", "deserialize"} and m[2] == ["&[u8]"]), None)
        mut_m = next((m for m in methods if m[0] == "mut" and m[2] in ([], ["u8"], ["&[u8]"]) and not _SKIP_RE.search(m[1])), None)
        if ser_m and deser_m and mut_m and _DERIVE_CLONE_EQ_RE.search(clean):
            op_call_a = f"a.{mut_m[1]}(payload)" if mut_m[2] == ["&[u8]"] else (f"a.{mut_m[1]}(payload[0])" if mut_m[2] == ["u8"] else f"a.{mut_m[1]}()")
            op_call_b = op_call_a.replace("a.", "b.", 1)
            prog = (
                "#![no_main]\n"
                "use libfuzzer_sys::fuzz_target;\n"
                "fuzz_target!(|data: &[u8]| {\n"
                "    if data.is_empty() { return; }\n"
                "    let payload = data;\n"
                f"    let mut s = {tpath}::{ctor_name}();\n"
                f"    let _ = s.{mut_m[1]}({'payload' if mut_m[2] == ['&[u8]'] else ('payload[0]' if mut_m[2] == ['u8'] else '')});\n"
                f"    let raw = s.{ser_m[1]}();\n"
                f"    if let Ok(mut b) = {tpath}::{deser_m[1]}(&raw) {{\n"
                "        let mut a = s.clone();\n"
                f"        let _ = {op_call_a};\n"
                f"        let _ = {op_call_b};\n"
                f"        assert_eq!(a, b, \"clone vs serialize/deserialize divergence on {tpath}\");\n"
                "    }\n"
                "});\n"
            )
            out.append((f"{type_name}::serde_metamorphic", prog, f"{tpath}::{ser_m[1]}"))
    return out


def prepare_rust_targets(
    root: Path,
    *,
    rustdoc_tools: RustTools | None = None,
    rustdoc_json: Path | None = None,
) -> list[RustTarget]:
    """Find the fuzz crates in ``root`` and write one for each library that has functions to fuzz."""
    found: list[RustTarget] = []
    generated: list[RustTarget] = []
    for path in sorted(root.rglob("Cargo.toml")):
        folder = path.parent
        rel = folder.relative_to(root)
        if path.is_symlink() or {"target", "vendor"} & set(rel.parts):
            continue
        manifest = _manifest(path)
        package = manifest.get("package") or {}
        if (package.get("metadata") or {}).get("cargo-fuzz"):
            found += [RustTarget(rel.as_posix(), str(b["name"])) for b in manifest.get("bin") or [] if b.get("name")]
            continue
        library = manifest.get("lib") or {}
        entry = folder / str(library.get("path") or "src/lib.rs")
        name = str(package.get("name") or "")
        if not name or not entry.is_file() or library.get("proc-macro") or is_cleanroom_excluded(rel / "Cargo.toml"):
            continue
        crate = str(library.get("name") or name.replace("-", "_"))
        fuzz_dir, bins, used = folder / _FUZZ_DIR, [], set()
        mod_entries = list(_modules(entry, crate))
        crate_types: dict[str, str] = {}
        crate_child_methods: dict[str, list[tuple[str, list[str]]]] = {}
        sources_cache: list[tuple[Path, str, frozenset[str] | None, str]] = []
        for file, module, names in mod_entries:
            src_txt = file.read_text(encoding="utf-8", errors="replace")
            sources_cache.append((file, module, names, src_txt))
            tp, cm = _collect_type_index(src_txt, module)
            crate_types.update(tp)
            crate_child_methods.update(cm)
        for file, module, names, source in sources_cache:
            wanted = [(label, _program(call, types), call.partition("(")[0], may_panic) for label, call, types, may_panic in _calls(source, module)]
            wanted += [(label, program, path, False) for label, program, path in _objects(source, module)]
            wanted += [
                (label, program, path, label.endswith("_panics"))
                for label, program, path in _deep_objects(
                    source, module, crate_types=crate_types, crate_child_methods=crate_child_methods
                )
            ]
            wanted += [(label, program, path, False) for label, program, path in _threaded_objects(source, module)]
            wanted += [(label, program, path, False) for label, program, path in _metamorphic_objects(source, module)]
            if module == crate and (rustdoc_json is not None or rustdoc_tools is not None):
                wanted += discover_rustdoc_api(
                    folder,
                    crate,
                    cargo=rustdoc_tools.cargo if rustdoc_tools else "cargo",
                    toolchain=rustdoc_tools.toolchain if rustdoc_tools else "",
                    rustdoc_json=rustdoc_json,
                )
            for label, program, tested, may_panic in wanted:
                if names is not None and re.split(r"::|_(?:from_str|try_from)$", label)[0] not in names:
                    continue
                base = re.sub(r"\W+", "_", f"{module.partition('::')[2]}_{label}").strip("_").lower()
                target = next(n for n in (base, *(f"{base}_{i}" for i in range(2, 9999))) if n not in used)
                used.add(target)
                bins.append((target, program))
                generated.append(RustTarget(fuzz_dir.relative_to(root).as_posix(), target, tested, may_panic, generated=True))
        if not bins:
            continue
        (fuzz_dir / "fuzz_targets").mkdir(parents=True, exist_ok=True)
        for target, program in bins:
            (fuzz_dir / "fuzz_targets" / f"{target}.rs").write_text(program, encoding="utf-8")
        (fuzz_dir / "Cargo.toml").write_text(
            f'[package]\nname = "{name}-krineon-fuzz"\nversion = "0.0.0"\npublish = false\nedition = "2021"\n\n[package.metadata]\ncargo-fuzz = true\n\n'
            f'[dependencies]\nlibfuzzer-sys = "0.4"\n\n[dependencies.{name}]\npath = ".."\n\n[workspace]\n'
            + "".join(f'\n[[bin]]\nname = "{t}"\npath = "fuzz_targets/{t}.rs"\ntest = false\ndoc = false\nbench = false\n' for t, _ in bins),
            encoding="utf-8",
        )
        lock = next((p / "Cargo.lock" for p in (folder, *folder.parents) if p.is_relative_to(root) and (p / "Cargo.lock").is_file()), None)
        if lock is not None:  # the versions that the project uses, which are also the ones in the cache
            shutil.copyfile(lock, fuzz_dir / "Cargo.lock")
    return found + sorted(generated, key=lambda t: t.may_panic)


def _classify(log: str, root: Path) -> tuple[str, str, int]:
    """``(message, file, line)`` of the failure, preferring a place in the project's own code."""
    fault, panic, old = _FAULT_RE.search(log), _PANIC_RE.search(log), _OLD_PANIC_RE.search(log)
    places: list[tuple[str, str]] = []
    if panic:
        message = "panic: " + " ".join(panic[3].split())
        places.append((panic[1], panic[2]))
    elif old:
        message = "panic: " + " ".join(old[1].split())
        places.append((old[2], old[3]))
    elif fault:
        san = fault[1] or fault[3] or "AddressSanitizer"
        kind = re.sub(r"\s+", "-", (fault[2] or fault[4] or "fault").strip())
        message = f"{san}: {kind}"
    else:
        return "", "", 0
    own_code = []
    for name, line in places + _FRAME_RE.findall(log):
        path = Path(os.path.normpath(root / name))
        if path.is_relative_to(root) and path.is_file():
            own_code.append((path.relative_to(root).as_posix(), int(line)))
    own_code.sort(key=lambda place: "fuzz_targets/" in place[0])  # the fuzz target itself only when nothing else is known
    return (message[:300], *own_code[0]) if own_code else (message[:300], "", 0)


_MIRI_UB_RE = re.compile(r"error:\s*Undefined Behavior:\s*([^\n]+)", re.IGNORECASE)
_MIRI_LOC_RE = re.compile(r"-->\s*([^:\s]+\.rs):(\d+):\d+")


def parse_miri_ub(log: str, root: Path) -> list[tuple[str, str, int]]:
    """Extract ``(message, file_path, line)`` findings from ``cargo miri`` stderr output."""
    hits: list[tuple[str, str, int]] = []
    seen: set[tuple[str, str, int]] = set()
    for match in _MIRI_UB_RE.finditer(log):
        msg = "Undefined Behavior: " + " ".join(match.group(1).split())[:260]
        window = log[match.end() : match.end() + 500]
        file_path, line = "", 0
        for loc in _MIRI_LOC_RE.finditer(window):
            cand = Path(os.path.normpath(root / loc.group(1)))
            if cand.is_relative_to(root):
                file_path, line = cand.relative_to(root).as_posix(), int(loc.group(2))
                break
        if not file_path and (first := _MIRI_LOC_RE.search(window)):
            file_path, line = first.group(1), int(first.group(2))
        key = (msg, file_path, line)
        if key not in seen:
            seen.add(key)
            hits.append(key)
    return hits


_MIRI_UNSTRUCTURED_SHIM = r"""
mod kr_unstructured {
    pub struct Unstructured<'a> {
        data: &'a [u8],
        pos: usize,
    }
    impl<'a> Unstructured<'a> {
        pub fn new(data: &'a [u8]) -> Self { Self { data, pos: 0 } }
        pub fn is_empty(&self) -> bool { self.pos >= self.data.len() }
        pub fn next_byte(&mut self) -> Result<u8, ()> {
            if self.pos < self.data.len() {
                let b = self.data[self.pos];
                self.pos += 1;
                Ok(b)
            } else {
                Err(())
            }
        }
        pub fn take_slice(&mut self, max_len: usize) -> Result<&'a [u8], ()> {
            let len = (self.next_byte()? as usize).min(max_len).min(self.data.len() - self.pos);
            let out = &self.data[self.pos..self.pos + len];
            self.pos += len;
            Ok(out)
        }
        pub fn arbitrary<T: KrArbitrary<'a>>(&mut self) -> Result<T, ()> {
            T::kr_arbitrary(self)
        }
    }
    pub trait KrArbitrary<'a>: Sized {
        fn kr_arbitrary(u: &mut Unstructured<'a>) -> Result<Self, ()>;
    }
    impl<'a> KrArbitrary<'a> for bool {
        fn kr_arbitrary(u: &mut Unstructured<'a>) -> Result<Self, ()> { Ok((u.next_byte()? & 1) != 0) }
    }
    impl<'a> KrArbitrary<'a> for u8 {
        fn kr_arbitrary(u: &mut Unstructured<'a>) -> Result<Self, ()> { u.next_byte() }
    }
    impl<'a> KrArbitrary<'a> for i8 {
        fn kr_arbitrary(u: &mut Unstructured<'a>) -> Result<Self, ()> { Ok(u.next_byte()? as i8) }
    }
    impl<'a> KrArbitrary<'a> for char {
        fn kr_arbitrary(u: &mut Unstructured<'a>) -> Result<Self, ()> { Ok((u.next_byte()? & 0x7f) as char) }
    }
    macro_rules! impl_int {
        ($($t:ty),*) => {$(
            impl<'a> KrArbitrary<'a> for $t {
                fn kr_arbitrary(u: &mut Unstructured<'a>) -> Result<Self, ()> {
                    let mut buf = [0u8; std::mem::size_of::<$t>()];
                    for slot in &mut buf { *slot = u.next_byte().unwrap_or(0); }
                    Ok(<$t>::from_le_bytes(buf))
                }
            }
        )*};
    }
    impl_int!(u16, u32, u64, u128, usize, i16, i32, i64, i128, isize, f32, f64);
    impl<'a> KrArbitrary<'a> for &'a [u8] {
        fn kr_arbitrary(u: &mut Unstructured<'a>) -> Result<Self, ()> { u.take_slice(64) }
    }
    impl<'a> KrArbitrary<'a> for &'a str {
        fn kr_arbitrary(u: &mut Unstructured<'a>) -> Result<Self, ()> {
            let s = u.take_slice(64)?;
            Ok(std::str::from_utf8(s).unwrap_or(""))
        }
    }
    impl<'a> KrArbitrary<'a> for Vec<u8> {
        fn kr_arbitrary(u: &mut Unstructured<'a>) -> Result<Self, ()> { Ok(u.take_slice(64)?.to_vec()) }
    }
    impl<'a> KrArbitrary<'a> for String {
        fn kr_arbitrary(u: &mut Unstructured<'a>) -> Result<Self, ()> {
            Ok(String::from_utf8_lossy(u.take_slice(64)?).into_owned())
        }
    }
    impl<'a, T: KrArbitrary<'a>> KrArbitrary<'a> for Option<T> {
        fn kr_arbitrary(u: &mut Unstructured<'a>) -> Result<Self, ()> {
            if bool::kr_arbitrary(u)? { Ok(Some(T::kr_arbitrary(u)?)) } else { Ok(None) }
        }
    }
    impl<'a, A: KrArbitrary<'a>> KrArbitrary<'a> for (A,) {
        fn kr_arbitrary(u: &mut Unstructured<'a>) -> Result<Self, ()> { Ok((A::kr_arbitrary(u)?,)) }
    }
    impl<'a, A: KrArbitrary<'a>, B: KrArbitrary<'a>> KrArbitrary<'a> for (A, B) {
        fn kr_arbitrary(u: &mut Unstructured<'a>) -> Result<Self, ()> { Ok((A::kr_arbitrary(u)?, B::kr_arbitrary(u)?)) }
    }
    impl<'a, A: KrArbitrary<'a>, B: KrArbitrary<'a>, C: KrArbitrary<'a>> KrArbitrary<'a> for (A, B, C) {
        fn kr_arbitrary(u: &mut Unstructured<'a>) -> Result<Self, ()> { Ok((A::kr_arbitrary(u)?, B::kr_arbitrary(u)?, C::kr_arbitrary(u)?)) }
    }
    impl<'a, A: KrArbitrary<'a>, B: KrArbitrary<'a>, C: KrArbitrary<'a>, D: KrArbitrary<'a>> KrArbitrary<'a> for (A, B, C, D) {
        fn kr_arbitrary(u: &mut Unstructured<'a>) -> Result<Self, ()> { Ok((A::kr_arbitrary(u)?, B::kr_arbitrary(u)?, C::kr_arbitrary(u)?, D::kr_arbitrary(u)?)) }
    }
    impl<'a, A: KrArbitrary<'a>, B: KrArbitrary<'a>, C: KrArbitrary<'a>, D: KrArbitrary<'a>, E: KrArbitrary<'a>> KrArbitrary<'a> for (A, B, C, D, E) {
        fn kr_arbitrary(u: &mut Unstructured<'a>) -> Result<Self, ()> { Ok((A::kr_arbitrary(u)?, B::kr_arbitrary(u)?, C::kr_arbitrary(u)?, D::kr_arbitrary(u)?, E::kr_arbitrary(u)?)) }
    }
}
"""


def build_miri_corpus_test(crate_name: str, target_source: str, seed_paths: list[Path]) -> str | None:
    """Synthesize a zero-dependency Rust #[test] replaying corpus seeds (including Unstructured stateful targets) under Miri."""
    m = re.search(r"libfuzzer_sys::fuzz_target!\(\s*\|(\w+)\s*:\s*([^|]+)\|\s*\{(.*)\}\s*\)\s*;", target_source, re.DOTALL)
    if not m:
        return None
    arg_name, arg_ty, raw_body = m.group(1), m.group(2).strip(), m.group(3).strip()
    body = raw_body.replace("libfuzzer_sys::arbitrary::Unstructured", "kr_unstructured::Unstructured")
    if "libfuzzer_sys::" in body:
        return None
    needs_shim = ("kr_unstructured::Unstructured" in body) or arg_ty not in {"&[u8]", "&str"}
    encoded_seeds: list[str] = []
    for p in seed_paths[:16]:
        try:
            raw = p.read_bytes()[:4096]
        except OSError:
            continue
        encoded_seeds.append("[" + ", ".join(str(b) for b in raw) + "]")
    if not encoded_seeds:
        encoded_seeds.append("[0, 1, 2, 3]")
    seed_lines = "\n".join(f"        &{arr}[..]," for arr in encoded_seeds)
    if arg_ty == "&str":
        call_block = (
            f"        if let Ok({arg_name}) = std::str::from_utf8(seed) {{\n"
            f"            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {{\n"
            f"                {body}\n"
            f"            }}));\n"
            f"        }}"
        )
    elif arg_ty == "&[u8]":
        call_block = (
            f"        let {arg_name}: &[u8] = seed;\n"
            f"        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {{\n"
            f"            {body}\n"
            f"        }}));"
        )
    else:
        call_block = (
            f"        let mut __kr_u = kr_unstructured::Unstructured::new(seed);\n"
            f"        if let Ok({arg_name}) = __kr_u.arbitrary::<{arg_ty}>() {{\n"
            f"            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {{\n"
            f"                {body}\n"
            f"            }}));\n"
            f"        }}"
        )
    shim = _MIRI_UNSTRUCTURED_SHIM if needs_shim else ""
    return (
        f"// Auto-generated by krineon for Miri corpus replay on {crate_name}\n"
        "#![allow(unused_mut, unused_variables, unused_must_use, unreachable_patterns, dead_code, clippy::all)]\n"
        f"{shim}\n"
        "#[test]\n"
        "fn krineon_miri_corpus_replay() {\n"
        "    let seeds: &[&[u8]] = &[\n"
        f"{seed_lines}\n"
        "    ];\n"
        "    for seed in seeds {\n"
        f"{call_block}\n"
        "    }\n"
        "}\n"
    )


class RustHunt:
    """The cargo-fuzz targets of one source tree, tried in turn over the rounds of a hunt."""

    mode = "cargo-fuzz"

    def __init__(self, store: CampaignStore, kernel: ProofKernel, spec: TargetSpec, work_dir: Path, tools: RustTools) -> None:
        self.store, self.spec, self.work_dir, self.tools = store, spec, work_dir, tools
        self.kernel = kernel
        self.root = (work_dir / "rust-src").resolve()
        kernel._materialize_source(spec, self.root)
        self.out = work_dir / "rust-out"
        self.out.mkdir()
        self.env = {
            "CARGO_NET_OFFLINE": "true",
            **kernel._build_env(spec, self.root, self.out),
            "PATH": tools.path,
            "RUSTUP_TOOLCHAIN": tools.toolchain,
            "RUSTUP_AUTO_INSTALL": "0",
        }
        self.targets = prepare_rust_targets(self.root, rustdoc_tools=tools if tools.path else None)
        self.broken: dict[str, str] = {}
        self.binaries: dict[str, Path] = {}
        self.sanitizers: dict[str, str] = {}
        self.digests: dict[str, dict[str, str]] = {}
        self.replayed: set[Path] = set()
        self.known: set[str] = set()
        self.costly = CostlyInputs(store, spec.spec_id)
        self._next = 0
        self._miri_ran = False
        self._loom_ran = False
        self._miri_replayed_targets: set[str] = set()

    def run_loom_pass(self, *, timeout: int = 90) -> list[dict[str, Any]]:
        """Synthesize and execute bounded ``loom::model`` tests in a disposable ``std::sync -> loom::sync`` crate copy."""
        if self._loom_ran:
            return []
        self._loom_ran = True
        leads: list[dict[str, Any]] = []
        loom_work = self.work_dir / "loom-work"
        for idx, manifest in enumerate(sorted(self.root.rglob("Cargo.toml"))):
            folder = manifest.parent
            rel = folder.relative_to(self.root)
            if manifest.is_symlink() or {"target", "vendor", _FUZZ_DIR} & set(rel.parts):
                continue
            mdata = _manifest(manifest)
            pkg = mdata.get("package") or {}
            lib = mdata.get("lib") or {}
            crate_name = str(lib.get("name") or str(pkg.get("name") or "").replace("-", "_"))
            entry = folder / str(lib.get("path") or "src/lib.rs")
            if not crate_name or not entry.is_file():
                continue
            loom_tests: list[tuple[str, str]] = []
            for file, module, _ in _modules(entry, crate_name):
                loom_tests.extend(build_loom_model_tests(crate_name, file.read_text(encoding="utf-8", errors="replace"), module))
            if not loom_tests:
                continue
            copy_dir = loom_work / f"crate-{idx}-{crate_name}"
            prep = prepare_loom_crate_copy(folder, copy_dir)
            if not prep.get("ok"):
                continue
            tests_dir = copy_dir / "tests"
            tests_dir.mkdir(exist_ok=True)
            for tname, code in loom_tests[:4]:
                tf = tests_dir / f"krineon_{tname}.rs"
                tf.write_text(code, encoding="utf-8")
                rc, log = run_group(
                    [self.tools.cargo, "test", "--offline", "--test", f"krineon_{tname}", "--target-dir", str(self.out / "loom")],
                    cwd=copy_dir,
                    env={**self.env, "RUSTFLAGS": f"{self.env.get('RUSTFLAGS', '')} --cfg loom".strip()},
                    timeout=timeout,
                    log_path=self.work_dir / f"loom-{tname}.log",
                )
                if rc != 0 and ("panicked at" in log or "FAILED" in log):
                    node_id = f"LEAD-LOOM-{hashlib.sha256(f'{crate_name}:{tname}'.encode()).hexdigest()[:16]}"
                    if node_id not in self.known:
                        self.known.add(node_id)
                        payload = {
                            "stage": "hunt",
                            "ruleId": "rust-loom-concurrency-bug",
                            "oracleId": "asan-fault",
                            "specId": self.spec.spec_id,
                            "title": f"Loom exhaustive interleaving failed on {crate_name}::{tname}",
                            "summary": " ".join(log.splitlines()[-8:])[:300],
                            "rewrittenFiles": prep["rewrittenFiles"],
                            "loomSource": prep["loomSource"],
                            "priority": 94,
                        }
                        blob = self.store.put_blob(log[-8192:].encode("utf-8", "replace"))
                        self.store.upsert_node(node_id, "lead", fingerprint=node_id, payload=payload, blob_sha256=blob)
                        leads.append({"leadId": node_id, "summary": payload["summary"]})
        return leads

    def run_miri_corpus_replay(self, target: RustTarget, corpus_dir: Path, *, timeout: int = 90) -> list[dict[str, Any]]:
        """Replay discovered cargo-fuzz corpus frontier seeds directly under ``cargo miri test``."""
        if target.key in self._miri_replayed_targets:
            return []
        code, _ = run_group(
            [self.tools.cargo, "miri", "--version"],
            cwd=self.root,
            env=self.env,
            timeout=15,
            log_path=self.work_dir / "miri-version.log",
        )
        if code != 0:
            return []
        fuzz_folder = self.root / target.fuzz_dir
        crate_dir = fuzz_folder.parent
        target_rs = fuzz_folder / "fuzz_targets" / f"{target.name}.rs"
        if not target_rs.is_file() or not (crate_dir / "Cargo.toml").is_file():
            return []
        has_unsafe = any(
            "unsafe" in rs.read_text(encoding="utf-8", errors="replace")
            for rs in crate_dir.rglob("*.rs")
            if rs.is_file() and not rs.is_symlink() and _FUZZ_DIR not in rs.parts
        )
        if not has_unsafe:
            return []
        seeds = sorted((p for p in corpus_dir.iterdir() if p.is_file()), key=lambda p: (p.stat().st_size, p.name))[:16]
        if not seeds:
            return []
        manifest = _manifest(crate_dir / "Cargo.toml")
        crate_name = str(((manifest.get("lib") or {}).get("name")) or ((manifest.get("package") or {}).get("name") or "")).replace("-", "_")
        test_code = build_miri_corpus_test(crate_name, target_rs.read_text(encoding="utf-8", errors="replace"), seeds)
        if not test_code:
            return []
        self._miri_replayed_targets.add(target.key)
        tests_dir = crate_dir / "tests"
        created_dir = not tests_dir.exists()
        tests_dir.mkdir(exist_ok=True)
        replay_file = tests_dir / "krineon_miri_corpus_replay.rs"
        leads: list[dict[str, Any]] = []
        try:
            replay_file.write_text(test_code, encoding="utf-8")
            _, log = run_group(
                [self.tools.cargo, "miri", "test", "--offline", "--test", "krineon_miri_corpus_replay", "--target-dir", str(self.out / "miri")],
                cwd=crate_dir,
                env=self.env,
                timeout=timeout,
                log_path=self.work_dir / f"miri-replay-{target.name}.log",
            )
            for message, file_path, line in parse_miri_ub(log, self.root):
                place = f"{file_path}:{line}" if file_path else re.sub(r"\d+", "N", message)
                node_id = f"LEAD-MIRI-CORPUS-{hashlib.sha256(f'{target.key}:{place}'.encode()).hexdigest()[:16]}"
                if node_id in self.known:
                    continue
                self.known.add(node_id)
                payload = {
                    "stage": "hunt",
                    "ruleId": "rust-miri-corpus-ub",
                    "oracleId": "asan-fault",
                    "specId": self.spec.spec_id,
                    "title": f"Rust Miri corpus replay detected UB in {target.tests or target.name}",
                    "summary": message,
                    "filePath": file_path or None,
                    "startLine": line or None,
                    "priority": 96,
                    "seedsReplayed": len(seeds),
                    "nextStep": "minimize failing corpus seed under cargo miri test to isolate Stacked/Tree Borrows UB",
                }
                blob = self.store.put_blob(log[-8192:].encode("utf-8", "replace"))
                self.store.upsert_node(node_id, "lead", fingerprint=node_id, payload=payload, blob_sha256=blob)
                leads.append({"leadId": node_id, "summary": message, "filePath": file_path, "startLine": line})
        finally:
            replay_file.unlink(missing_ok=True)
            if created_dir:
                try:
                    tests_dir.rmdir()
                except OSError:
                    pass
        return leads

    def run_miri_pass(self, *, timeout: int = 120) -> list[dict[str, Any]]:
        """Run ``cargo miri test --offline`` on crates containing ``unsafe`` blocks when Miri is installed."""
        if self._miri_ran:
            return []
        self._miri_ran = True
        code, _ = run_group(
            [self.tools.cargo, "miri", "--version"],
            cwd=self.root,
            env=self.env,
            timeout=15,
            log_path=self.work_dir / "miri-version.log",
        )
        if code != 0:
            return []
        leads: list[dict[str, Any]] = []
        for manifest in sorted(self.root.rglob("Cargo.toml")):
            folder = manifest.parent
            rel = folder.relative_to(self.root)
            if manifest.is_symlink() or {"target", "vendor", _FUZZ_DIR} & set(rel.parts):
                continue
            has_unsafe = any(
                "unsafe" in rs.read_text(encoding="utf-8", errors="replace")
                for rs in folder.rglob("*.rs")
                if rs.is_file() and not rs.is_symlink() and _FUZZ_DIR not in rs.parts
            )
            if not has_unsafe:
                continue
            _, log = run_group(
                [self.tools.cargo, "miri", "test", "--offline", "--target-dir", str(self.out / "miri")],
                cwd=folder,
                env=self.env,
                timeout=timeout,
                log_path=self.work_dir / "miri.log",
            )
            for message, file_path, line in parse_miri_ub(log, self.root):
                place = f"{file_path}:{line}" if file_path else re.sub(r"\d+", "N", message)
                node_id = f"LEAD-MIRI-{hashlib.sha256(place.encode()).hexdigest()[:16]}"
                if node_id in self.known:
                    continue
                self.known.add(node_id)
                payload = {
                    "stage": "hunt",
                    "ruleId": "rust-miri-ub",
                    "oracleId": "asan-fault",
                    "specId": self.spec.spec_id,
                    "title": "Rust Miri detected Stacked/Tree Borrows or memory UB",
                    "summary": message,
                    "filePath": file_path or None,
                    "startLine": line or None,
                    "priority": 95,
                    "nextStep": "reproduce under cargo miri test or with release optimizations to confirm UB impact",
                }
                blob = self.store.put_blob(log[-8192:].encode("utf-8", "replace"))
                self.store.upsert_node(node_id, "lead", fingerprint=node_id, payload=payload, blob_sha256=blob)
                leads.append({"leadId": node_id, "summary": message, "filePath": file_path, "startLine": line})
        return leads

    def _build(self, target: RustTarget) -> Path | None:
        if target.key in self.binaries:
            return self.binaries[target.key]
        folder = self.root / target.fuzz_dir
        is_threaded = target.name.endswith("threaded_methods")
        # For 2-thread concurrency targets, try ThreadSanitizer first so non-crashing Sync/UnsafeCell races are caught!
        san_modes = (["--sanitizer=thread"], []) if is_threaded else ([],)
        code, log, built, used_san = 1, "", None, ""
        for san_args in san_modes:
            for _ in range(_MAX_REPAIRS):
                code, log = run_group(
                    [
                        self.tools.cargo,
                        "fuzz",
                        "build",
                        *san_args,
                        "--fuzz-dir",
                        str(folder),
                        "--target-dir",
                        str(self.out),
                        target.name,
                    ],
                    cwd=folder,
                    env=self.env,
                    timeout=900,
                    log_path=self.work_dir / "cargo-fuzz.log",
                )
                if code == 0 or not target.generated or not _leave_out(folder / "fuzz_targets" / f"{target.name}.rs", log):
                    break
            built = next((p for p in self.out.glob(f"*/release/{target.name}") if p.is_file()), None)
            if code == 0 and built is not None:
                used_san = "thread" if san_args else ""
                break
        if code != 0 or built is None:
            errors = re.findall(r"^error(?:\[E\d+\])?: .*$", log, re.MULTILINE)
            reason = " ".join((errors[0] if errors else log).split())[-300:]
            if "offline" in log or "--offline" in log:
                reason += " (a crate is not in the local cargo cache, and nothing is downloaded here: run `cargo fetch` for it first)"
            self.broken[target.key] = reason
            return None
        kept = self.work_dir / "rust-bin" / hashlib.sha256(target.key.encode()).hexdigest()[:16] / target.name
        kept.parent.mkdir(parents=True)
        shutil.copy2(built, kept)  # two fuzz crates may use the same name
        self.binaries[target.key] = kept
        self.sanitizers[target.key] = used_san
        folder_corpus = kept.parent / "corpus"
        write_corpus(folder_corpus, [b"0", *load_corpus(self.store, f"{self.spec.spec_id}:{target.key}")])
        (kept.parent / "crashes").mkdir()
        own = folder / "corpus" / target.name
        for seed in sorted(p for p in own.iterdir() if p.is_file())[:5000] if own.is_dir() else []:
            shutil.copyfile(seed, folder_corpus / seed.name)
        return kept

    def round(self, *, seconds: int, workers: int) -> dict[str, Any]:
        """Fuzz one target after another. Building is slow and not part of the time asked for."""
        entry: dict[str, Any] = {"executions": 0, "maxCov": 0, "functions": [], "otherArtifacts": {}, "leads": [], "verdicts": []}
        if not self._miri_ran:
            entry["leads"] += self.run_miri_pass(timeout=min(120, max(30, seconds * 2)))
        if not self._loom_ran:
            entry["leads"] += self.run_loom_pass(timeout=min(90, max(20, seconds * 2)))
        count, batch, looked = max(1, seconds // 10), [], 0
        while len(batch) < count and looked < len(self.targets):
            target = self.targets[self._next % len(self.targets)]
            self._next, looked = self._next + 1, looked + 1
            if target.key not in self.broken and (binary := self._build(target)) is not None:
                batch.append((target, binary))
        for target, binary in batch:
            self._fuzz(target, binary, max(1, seconds // len(batch)), workers, entry)
        return entry

    def _fuzz(self, target: RustTarget, binary: Path, share: int, workers: int, entry: dict[str, Any]) -> None:
        corpus, crashes = binary.parent / "corpus", binary.parent / "crashes"
        env = fuzz_env(binary.parent)
        with ThreadPoolExecutor(1) as pool:
            memory = pool.submit(memory_pass, binary, corpus, crashes, seconds=share, max_len=None, work_dir=binary.parent, env=env)
            _, log = run_group(
                [
                    str(binary), str(corpus), f"-artifact_prefix={crashes}/", f"-max_total_time={share}", f"-fork={max(1, workers)}",
                    "-ignore_crashes=1", "-ignore_timeouts=1", "-ignore_ooms=1", "-timeout=2", "-report_slow_units=1",
                    "-use_value_profile=1", "-detect_leaks=0",
                ],  # fmt: skip
                cwd=binary.parent,
                env=env,
                timeout=share + 60,
                log_path=binary.parent / "fuzz.log",
            )
            memory.result()
        executions = max(map(int, _EXECS_RE.findall(log)), default=0)
        entry["executions"] += executions
        entry["maxCov"] = max([entry["maxCov"], *map(int, _COV_RE.findall(log))])
        entry["functions"].append(target.tests or target.key)
        if not executions:
            self.broken[target.key] = " ".join(log.split())[-300:] or "the target ran no input"
        save_corpus(self.store, f"{self.spec.spec_id}:{target.key}", corpus, self.digests.setdefault(target.key, {}))
        new = sorted((p for p in crashes.iterdir() if p not in self.replayed), key=lambda p: (p.stat().st_size, p.name))
        self.replayed.update(new)
        replays = 0
        for artifact in new:
            kind = artifact.name.partition("-")[0]
            if kind != "crash" or replays >= _MAX_REPLAYS:
                entry["otherArtifacts"][kind] = entry["otherArtifacts"].get(kind, 0) + 1
                continue
            replays += 1
            env = {**fuzz_env(binary.parent, symbolize=True), "RUST_BACKTRACE": "1"}
            _, log = run_group([str(binary), "-detect_leaks=0", str(artifact)], cwd=self.root, env=env, timeout=30, log_path=binary.parent / "replay.log")
            message, file_path, line = _classify(log, self.root)
            raw_bytes = artifact.read_bytes()
            if message and (lead := self._lead(target, message, file_path, line, raw_bytes)):
                entry["leads"].append(lead)
                if message.startswith(("AddressSanitizer:", "MemorySanitizer:", "ThreadSanitizer:")):
                    if promoted := self._promote_memory_fault(target, message, raw_bytes, harness_binary=binary):
                        entry.setdefault("verdicts", []).append(promoted)
        entry["leads"] += self.run_miri_corpus_replay(target, corpus, timeout=min(90, max(20, share * 2)))
        env = fuzz_env(binary.parent, symbolize=True)
        entry["leads"] += self.costly.leads(
            [p for p in new if not p.name.startswith("crash-")],
            libfuzzer_replay(binary, cwd=self.root, env=env, log_path=binary.parent / "costly.log"),
            what=target.tests or target.name,
            ordinary=self.spec.benign_baseline or b"ok\n",
            root=self.root,
            work_dir=binary.parent,
        )

    def _lead(self, target: RustTarget, message: str, file_path: str, line: int, raw: bytes) -> dict[str, Any] | None:
        what = target.tests or target.name
        place = f"{file_path}:{line}" if file_path else re.sub(r"\d+", "N", message)
        kind = message.split(":")[0]
        node_id = f"LEAD-RUST-{hashlib.sha256(f'{kind}:{place}'.encode()).hexdigest()[:16]}"
        if node_id in self.known:
            return None
        self.known.add(node_id)
        memory = kind in {"AddressSanitizer", "MemorySanitizer", "ThreadSanitizer"}
        overflow = re.search(r"attempt to .* with overflow", message) is not None
        payload = {
            "stage": "hunt",
            "ruleId": "rust-fuzz-memory-fault" if memory else "rust-fuzz-panic",
            "oracleId": "asan-fault" if memory else "semantic-review",
            "specId": self.spec.spec_id,
            "title": f"{what} fails on fuzzed input",
            "summary": f"{what}: {message}",
            "filePath": file_path or None,
            "startLine": line or None,
            "function": what,
            "documentedPanic": target.may_panic,
            "priority": 90 if memory else 40 if target.may_panic else 70,
            "nextStep": "reproduce it through the registered target with asan-fault"
            if memory
            else "a release build wraps here instead of panicking: check what the wrong value is used for"
            if overflow
            else "show who can send this input, then prove the effect: web-dos if it ends a server",
        }
        blob = self.store.put_blob(raw)
        self.store.upsert_node(node_id, "lead", fingerprint=node_id, payload=payload, blob_sha256=blob)
        return {"leadId": node_id, "summary": payload["summary"], "filePath": file_path, "startLine": line, "inputSha256": blob}

    def build_rust_harness_spec(
        self,
        target: RustTarget,
        *,
        harness_binary: Path | None = None,
        force_source_build: bool = False,
    ) -> TargetSpec | None:
        """Build a durable, post-hunt verifiable ``harness-only`` TargetSpec for a Rust fuzz target.

        When the generated ``fuzz_targets/<target>.rs`` + ``Cargo.toml`` exist and ``cargo-fuzz``
        is available (or ``force_source_build=True``), embeds the harness sources in ``build_command``
        and compiles from ``{src}`` via ``cargo fuzz build`` so post-hunt ``krineon verify`` and
        ``krineon repair --patch`` recompile patched Rust code cleanly. Otherwise persists a durable
        copy of ``harness_binary`` inside ``kernel.state_dir/harnesses`` rather than referencing
        an ephemeral ``/tmp`` hunt directory.
        """
        safe_name = re.sub(r"[^A-Za-z0-9_-]+", "-", target.name).strip("-")[:40] or "fuzz"
        verify_spec_id = f"{self.spec.spec_id}-rust-{safe_name}"
        fuzz_folder = self.root / target.fuzz_dir
        target_rs = fuzz_folder / "fuzz_targets" / f"{target.name}.rs"
        fuzz_toml = fuzz_folder / "Cargo.toml"
        has_sources = target_rs.is_file() and fuzz_toml.is_file()
        can_source_build = has_sources and (force_source_build or bool(self.tools.path))
        san_name = self.sanitizers.get(target.key, "")

        base_meta: dict[str, Any] = {}
        if isinstance(self.spec.metadata.get("buildEnv"), dict):
            base_meta["buildEnv"] = dict(self.spec.metadata["buildEnv"])

        if can_source_build:
            rs_b64 = base64.b64encode(target_rs.read_bytes()).decode("ascii")
            toml_b64 = base64.b64encode(fuzz_toml.read_bytes()).decode("ascii")
            fuzz_lock = fuzz_folder / "Cargo.lock"
            lock_b64 = base64.b64encode(fuzz_lock.read_bytes()).decode("ascii") if fuzz_lock.is_file() else ""
            return TargetSpec(
                spec_id=verify_spec_id,
                kind=TargetKind.GIT_BUILD,
                source_uri=self.spec.source_uri,
                revision=self.spec.revision,
                ingress=IngressSpec(
                    kind="file",
                    argv=("-detect_leaks=0",),
                    custom_harness=True,
                    library_entrypoint=True,
                ),
                build_command=(
                    "sh",
                    "-c",
                    _RUST_HARNESS_BUILD_SCRIPT,
                    "krineon-rust-harness",
                    "{src}",
                    "{out}",
                    target.fuzz_dir,
                    target.name,
                    rs_b64,
                    toml_b64,
                    lock_b64,
                    san_name,
                    self.tools.cargo,
                    self.tools.toolchain,
                    self.tools.path,
                ),
                test_command=self.spec.test_command,
                pinned_test_paths=self.spec.pinned_test_paths,
                benign_baseline=b"",
                metadata={
                    **base_meta,
                    "buildTimeoutSeconds": max(600.0, float(self.spec.metadata.get("buildTimeoutSeconds") or 0.0)),
                    "harness": {
                        "language": "rust",
                        "target": target.name,
                        "tests": target.tests,
                        "fuzzDir": target.fuzz_dir,
                        "rebuildsFromSource": True,
                        "hasEmbeddedLockfile": bool(lock_b64),
                        "inheritsTestCommand": bool(self.spec.test_command),
                        "sanitizer": san_name or "address",
                    },
                },
            )

        if harness_binary is not None and harness_binary.is_file():
            durable_dir = self.kernel.state_dir / "harnesses"
            durable_dir.mkdir(parents=True, exist_ok=True)
            durable_bin = durable_dir / f"{verify_spec_id}.bin"
            shutil.copy2(harness_binary.resolve(), durable_bin)
            return TargetSpec(
                spec_id=verify_spec_id,
                kind=TargetKind.GIT_BUILD,
                source_uri=self.spec.source_uri,
                revision=self.spec.revision,
                ingress=IngressSpec(
                    kind="file",
                    argv=("-detect_leaks=0",),
                    custom_harness=True,
                    library_entrypoint=True,
                ),
                build_command=(
                    "sh",
                    "-c",
                    'cp "$1" "$2/target" && chmod +x "$2/target"',
                    "krineon-rust-harness",
                    str(durable_bin.resolve()),
                    "{out}",
                ),
                test_command=self.spec.test_command,
                pinned_test_paths=self.spec.pinned_test_paths,
                benign_baseline=b"",
                metadata={
                    **base_meta,
                    "harness": {
                        "language": "rust",
                        "target": target.name,
                        "tests": target.tests,
                        "rebuildsFromSource": False,
                        "inheritsTestCommand": bool(self.spec.test_command),
                        "durableBinary": str(durable_bin.resolve()),
                    },
                },
            )
        return None

    def _promote_memory_fault(
        self,
        target: RustTarget,
        message: str,
        raw: bytes,
        *,
        harness_binary: Path | None = None,
    ) -> dict[str, Any] | None:
        """Promote a genuine Rust ASan/TSan/MSan fault to a ProofKernel verdict.

        Registers a durable ``harness-only`` TargetSpec (embedding the Rust fuzz target and
        recompiling via ``cargo fuzz build`` whenever ``cargo-fuzz`` is available, so post-hunt
        ``krineon verify`` and ``krineon repair --patch`` survive temporary directory cleanup and
        rebuild patched Rust code). Falls back to a durable binary copy in ``kernel.state_dir``
        or the stock spec when ``cargo-fuzz`` is absent.
        """
        verify_spec_id = self.spec.spec_id
        harness_spec = self.build_rust_harness_spec(target, harness_binary=harness_binary)
        if harness_spec is not None:
            verify_spec_id = harness_spec.spec_id
            try:
                self.kernel.registry.register(harness_spec)
            except Exception:
                verify_spec_id = self.spec.spec_id
        elif self.spec.ingress.kind not in {"stdin", "file"}:
            return None
        try:
            receipt = self.kernel.verify(verify_spec_id, OracleId.ASAN_FAULT, raw, repetitions=2).to_dict()
        except Exception:
            return None
        verdict_row = self.store.record_receipt(receipt)
        if receipt.get("status") != VerdictStatus.CONFIRMED.value:
            return None
        w_sha = self.store.put_blob(raw)
        return {
            "verdictId": verdict_row["id"],
            "specId": verify_spec_id,
            "oracleId": OracleId.ASAN_FAULT.value,
            "witnessSha256": w_sha,
            "crashSignature": f"rust:{target.name}:{message[:80]}",
            "proofTier": receipt.get("proofTier"),
            "derivationSha256": receipt.get("derivationSha256"),
        }
