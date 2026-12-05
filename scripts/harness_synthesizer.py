#!/usr/bin/env python3
"""Synthesize and iteratively repair evidence-bound fuzz harnesses.

Supports both reviewed target adapters (`abiInferred: False`) and automatic
source/header/`compile_commands.json` ABI discovery (`abiInferred: True`) across:
- `libfuzzer` / `libfuzzer-custom-mutator`
- `libfuzzer-fdp` (`FuzzedDataProvider` typed parameter & stateful class fuzzing)
- `state-sequence`
- `fuzztest-protobuf`
- `cargo-fuzz` (Rust `libfuzzer-sys` + `arbitrary::Unstructured`)
- `fuzzilli-template` / `fuzzilli-profile` (JS engine Swift & JS generators)
- `syzkaller-syzlang` (Linux kernel syscall/`ioctl` `syzlang` + static C harness)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

try:
    from compile_context import discover_abi as discover_clang_abi
except ModuleNotFoundError:
    from scripts.compile_context import discover_abi as discover_clang_abi


class HarnessSynthesisError(RuntimeError):
    pass


KINDS = {
    "libfuzzer",
    "libfuzzer-custom-mutator",
    "libfuzzer-fdp",
    "state-sequence",
    "fuzztest-protobuf",
    "cargo-fuzz",
    "fuzzilli-template",
    "fuzzilli-profile",
    "syzkaller-syzlang",
}
IMAGE_DIGEST = re.compile(r"^[^\s@]+@sha256:[0-9a-f]{64}$")
IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_:<>]*$")

FALLBACK_FDP_SHIM = """#if __has_include(<fuzzer/FuzzedDataProvider.h>)
#include <fuzzer/FuzzedDataProvider.h>
#else
#include <algorithm>
#include <cstring>
#include <string>
#include <type_traits>
#include <vector>
class FuzzedDataProvider {
 public:
  FuzzedDataProvider(const uint8_t* data, size_t size) : ptr_(data), rem_(size) {}
  size_t remaining_bytes() const { return rem_; }
  bool ConsumeBool() { return ConsumeIntegral<uint8_t>() & 1; }
  template <typename T>
  T ConsumeIntegral() {
    static_assert(std::is_integral<T>::value, "integral required");
    T out = 0;
    size_t n = std::min(sizeof(T), rem_);
    if (n > 0) {
      std::memcpy(&out, ptr_ + rem_ - n, n);
      rem_ -= n;
    }
    return out;
  }
  template <typename T>
  T ConsumeIntegralInRange(T low, T high) {
    if (low >= high) return low;
    uint64_t range = static_cast<uint64_t>(high) - static_cast<uint64_t>(low);
    uint64_t raw = ConsumeIntegral<uint64_t>();
    return static_cast<T>(low + (range == UINT64_MAX ? raw : (raw % (range + 1))));
  }
  template <typename T>
  T ConsumeFloatingPoint() {
    return static_cast<T>(ConsumeIntegral<int32_t>()) / static_cast<T>(256.0);
  }
  template <typename T = uint8_t>
  std::vector<T> ConsumeBytes(size_t count) {
    size_t n = std::min(count * sizeof(T), rem_) / sizeof(T);
    std::vector<T> out(n);
    if (n > 0) {
      std::memcpy(out.data(), ptr_, n * sizeof(T));
      ptr_ += n * sizeof(T);
      rem_ -= n * sizeof(T);
    }
    return out;
  }
  template <typename T = uint8_t>
  std::vector<T> ConsumeRemainingBytes() {
    return ConsumeBytes<T>(rem_ / sizeof(T));
  }
  std::string ConsumeRandomLengthString(size_t max_length = 4096) {
    size_t cap = std::min(max_length, rem_);
    size_t len = cap == 0 ? 0 : ConsumeIntegralInRange<size_t>(0, cap);
    len = std::min(len, rem_);
    std::string s(reinterpret_cast<const char*>(ptr_), len);
    ptr_ += len;
    rem_ -= len;
    return s;
  }
  std::string ConsumeRemainingBytesAsString() {
    std::string s(reinterpret_cast<const char*>(ptr_), rem_);
    ptr_ += rem_;
    rem_ = 0;
    return s;
  }
 private:
  const uint8_t* ptr_;
  size_t rem_;
};
#endif
"""


def read_object(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise HarnessSynthesisError(f"expected a JSON object: {path}")
    return value


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def safe_relative(root: Path, value: Any, field: str) -> Path:
    relative = Path(str(value or ""))
    if not str(relative) or relative.is_absolute() or ".." in relative.parts:
        raise HarnessSynthesisError(f"{field} must be a source-root-relative path")
    path = (root / relative).resolve()
    try:
        path.relative_to(root)
    except ValueError as exc:
        raise HarnessSynthesisError(f"{field} escapes the source root") from exc
    if not path.is_file():
        raise HarnessSynthesisError(f"{field} does not exist: {relative}")
    return path


def string_list(value: Any, field: str, *, maximum: int = 64) -> list[str]:
    if not isinstance(value, list) or len(value) > maximum:
        raise HarnessSynthesisError(f"{field} must be an array of at most {maximum} strings")
    if not all(isinstance(item, str) and "\x00" not in item for item in value):
        raise HarnessSynthesisError(f"{field} contains a non-string or NUL")
    return value


def include_lines(
    headers: list[str], *, c_only: bool = False, include_defaults: bool = True
) -> str:
    rendered = []
    if include_defaults:
        rendered = (
            ["#include <stddef.h>", "#include <stdint.h>", "#include <stdlib.h>"]
            if c_only
            else ["#include <cstddef>", "#include <cstdint>", "#include <cstdlib>"]
        )
    for header in headers:
        if header.startswith("<") and header.endswith(">"):
            inner = header[1:-1]
            if not re.fullmatch(r"[A-Za-z0-9_./+-]+", inner):
                raise HarnessSynthesisError(f"unsafe header name: {header}")
            rendered.append(f"#include <{inner}>")
        else:
            if not re.fullmatch(r"[A-Za-z0-9_./+-]+", header):
                raise HarnessSynthesisError(f"unsafe header name: {header}")
            rendered.append(f'#include "{header}"')
    return "\n".join(rendered)


def _split_c_params(raw: str) -> list[dict[str, str]]:
    cleaned = raw.strip()
    if not cleaned or cleaned == "void":
        return []
    parts: list[str] = []
    depth = 0
    current: list[str] = []
    for ch in cleaned:
        if ch in "<(":
            depth += 1
        elif ch in ">)":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(ch)
    if current:
        parts.append("".join(current).strip())
    result: list[dict[str, str]] = []
    for idx, part in enumerate(parts):
        base = part.split("=", 1)[0].strip()
        m = re.match(r"^(.*?[\s*&])([A-Za-z_][A-Za-z0-9_]*)$", base)
        if m:
            ptype = " ".join(m.group(1).split())
            pname = m.group(2)
        else:
            ptype = " ".join(base.split())
            pname = f"arg{idx}"
        result.append({"type": ptype, "name": pname})
    return result


def _strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    text = re.sub(r"//[^\n]*", " ", text)
    return text


def _enclosing_namespaces(text: str, pos: int) -> list[str]:
    prefix = text[:pos]
    stack: list[tuple[str | None, int]] = []
    tokens = re.finditer(r"\bnamespace\s+([A-Za-z_][A-Za-z0-9_:]*)\s*\{|\{|\}", prefix)
    depth = 0
    for tok in tokens:
        s = tok.group(0)
        if s.startswith("namespace"):
            depth += 1
            stack.append((tok.group(1), depth))
        elif s == "{":
            depth += 1
        elif s == "}":
            while stack and stack[-1][1] == depth:
                stack.pop()
            depth = max(0, depth - 1)
    return [ns for ns, _ in stack if ns]


def discover_target_abi(
    source_root: Path,
    source_path: Path,
    spec: dict[str, Any],
) -> dict[str, Any]:
    """Automatically infer target function/class/crate/driver ABI from source and headers."""
    kind = str(spec.get("kind") or "libfuzzer-fdp")
    target_fn = str(spec.get("function") or "").strip()
    target_class = str(spec.get("class") or "").strip()

    if kind == "cargo-fuzz":
        cargo_toml = source_root / "Cargo.toml"
        crate_name = source_root.name.replace("-", "_")
        if cargo_toml.is_file():
            m = re.search(r'^\s*name\s*=\s*"([^"]+)"', cargo_toml.read_text(encoding="utf-8"), re.M)
            if m:
                crate_name = m.group(1).replace("-", "_")
        rs_text = _strip_comments(source_path.read_text(encoding="utf-8", errors="replace"))
        fn_pattern = (
            rf"\bpub\s+fn\s+({re.escape(target_fn)})\s*\(([^)]*)\)"
            if target_fn
            else r"\bpub\s+fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)"
        )
        m = re.search(fn_pattern, rs_text)
        if not m:
            raise HarnessSynthesisError(f"could not discover public Rust fn in {source_path}")
        fn_name, raw_params = m.group(1), m.group(2)
        rust_params: list[dict[str, str]] = []
        for idx, p in enumerate([x.strip() for x in raw_params.split(",") if x.strip()]):
            if ":" in p:
                pname, ptype = [s.strip() for s in p.split(":", 1)]
                rust_params.append({"name": pname or f"arg{idx}", "type": ptype})
        return {
            "crateName": crate_name,
            "cratePath": "..",
            "function": fn_name,
            "parameters": rust_params,
        }

    if kind == "syzkaller-syzlang":
        c_text = _strip_comments(source_path.read_text(encoding="utf-8", errors="replace"))
        dev_match = re.search(r'"(/dev/[A-Za-z0-9_.-]+)"', c_text) or re.search(
            r"\.name\s*=\s*\"([A-Za-z0-9_.-]+)\"", c_text
        )
        dev_path = (
            dev_match.group(1)
            if dev_match and dev_match.group(1).startswith("/dev/")
            else f"/dev/{dev_match.group(1)}"
            if dev_match
            else "/dev/krineon_target"
        )
        structs: list[dict[str, Any]] = []
        for sm in re.finditer(r"\bstruct\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{([^}]+)\}", c_text):
            sname, sbody = sm.group(1), sm.group(2)
            fields: list[dict[str, str]] = []
            for line in sbody.split(";"):
                line = line.strip()
                if not line:
                    continue
                arr = re.match(r"^(.*?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\[(\d+)\]$", line)
                if arr:
                    fields.append({"type": arr.group(1).strip(), "name": arr.group(2), "count": arr.group(3)})
                else:
                    fm = re.match(r"^(.*?[\s*])([A-Za-z_][A-Za-z0-9_]*)$", line)
                    if fm:
                        fields.append({"type": fm.group(1).strip(), "name": fm.group(2)})
            if fields:
                structs.append({"name": sname, "fields": fields})
        ioctls: list[dict[str, Any]] = []
        for im in re.finditer(
            r"#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)\s+(_IO|_IOR|_IOW|_IOWR)\s*\(\s*([^,]+)\s*,\s*([^,)]+)(?:\s*,\s*([^)]+))?\)",
            source_path.read_text(encoding="utf-8", errors="replace"),
        ):
            ioctls.append(
                {
                    "name": im.group(1),
                    "macro": im.group(2),
                    "magic": im.group(3).strip(),
                    "nr": im.group(4).strip(),
                    "argType": (im.group(5) or "").strip(),
                }
            )
        return {"devicePath": dev_path, "structs": structs, "ioctls": ioctls}

    if kind == "fuzzilli-profile":
        js_text = source_path.read_text(encoding="utf-8", errors="replace")
        constructors = sorted(set(re.findall(r"\bclass\s+([A-Z][A-Za-z0-9_]*)", js_text)))
        methods = sorted(
            set(
                m
                for m in re.findall(r"\b([a-z][A-Za-z0-9_]{2,32})\s*\(", js_text)
                if m not in {"if", "for", "while", "switch", "return", "catch", "function"}
            )
        )[:16]
        return {
            "name": str(spec.get("name") or "KrineonAutoProfile"),
            "constructors": constructors[:8],
            "operations": methods or ["triggerBoundary"],
        }

    compile_commands = Path(str(spec["compileCommands"])) if spec.get("compileCommands") else None
    frozen_manifest = Path(str(spec["frozenManifest"])) if spec.get("frozenManifest") else None
    clang_value = discover_clang_abi(
        source_root,
        source_path,
        function=target_fn,
        target_class=target_class,
        compile_commands=compile_commands,
        frozen_manifest=frozen_manifest,
    )
    if clang_value is not None:
        return clang_value

    # C / C++ header + function / class discovery
    search_files: list[Path] = []
    for ext in ("*.h", "*.hh", "*.hpp", "*.hxx"):
        search_files.extend(sorted(source_root.rglob(ext)))
    if source_path not in search_files:
        search_files.insert(0, source_path)

    headers: list[str] = []
    stem = source_path.stem
    for h in search_files:
        if h.suffix.lower() in {".h", ".hh", ".hpp", ".hxx"} and h.stem == stem:
            headers.append(h.relative_to(source_root).as_posix())

    if target_class:
        for candidate_file in search_files:
            raw = _strip_comments(candidate_file.read_text(encoding="utf-8", errors="replace"))
            cm = re.search(rf"\b(?:class|struct)\s+{re.escape(target_class)}\b\s*\{{", raw)
            if not cm:
                continue
            ns = "::".join(_enclosing_namespaces(raw, cm.start()))
            qualified = f"{ns}::{target_class}" if ns else target_class
            if candidate_file.suffix.lower() in {".h", ".hh", ".hpp", ".hxx"}:
                rel_h = candidate_file.relative_to(source_root).as_posix()
                if rel_h not in headers:
                    headers.insert(0, rel_h)
            body_start = cm.end()
            depth = 1
            pos = body_start
            while pos < len(raw) and depth > 0:
                if raw[pos] == "{":
                    depth += 1
                elif raw[pos] == "}":
                    depth -= 1
                pos += 1
            class_body = raw[body_start : pos - 1]
            methods: list[dict[str, Any]] = []
            for mm in re.finditer(
                r"\b([A-Za-z_][A-Za-z0-9_:<>*&\s]*?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^;{}]*)\)",
                class_body,
            ):
                ret, mname, mparams = mm.group(1).strip(), mm.group(2).strip(), mm.group(3).strip()
                if mname == target_class or mname.startswith("~") or ret in {"return", "if", "while"}:
                    continue
                methods.append({"name": mname, "returnType": ret, "parameters": _split_c_params(mparams)})
            if methods:
                return {
                    "headers": headers,
                    "class": qualified,
                    "methods": methods,
                }

    for candidate_file in search_files:
        raw = _strip_comments(candidate_file.read_text(encoding="utf-8", errors="replace"))
        pattern = (
            rf"\b([A-Za-z_][A-Za-z0-9_:<>*&\s]*?)\s+({re.escape(target_fn)})\s*\(([^;{{}}]*)\)\s*(?:;|\{{)"
            if target_fn
            else r"\b([A-Za-z_][A-Za-z0-9_:<>*&\s]*?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^;{}]*)\)\s*(?:;|\{)"
        )
        for fm in re.finditer(pattern, raw):
            ret = " ".join(fm.group(1).split())
            fname = fm.group(2).strip()
            if fname in {"main", "LLVMFuzzerTestOneInput", "if", "for", "while", "switch", "sizeof"}:
                continue
            if any(kw in ret.split() for kw in ("return", "else", "typedef")):
                continue
            ns = "::".join(_enclosing_namespaces(raw, fm.start()))
            qualified = f"{ns}::{fname}" if ns else fname
            if candidate_file.suffix.lower() in {".h", ".hh", ".hpp", ".hxx"}:
                rel_h = candidate_file.relative_to(source_root).as_posix()
                if rel_h not in headers:
                    headers.insert(0, rel_h)
            return {
                "headers": headers,
                "function": qualified,
                "returnType": ret,
                "parameters": _split_c_params(fm.group(3)),
            }
    raise HarnessSynthesisError(
        f"unable to auto-discover C/C++ target ABI in {source_path}; supply function, class, or adapter"
    )


def _render_fdp_args(params: list[dict[str, str]], prefix: str = "arg") -> tuple[list[str], list[str]]:
    """Render C++ local variable declarations and call arguments using FuzzedDataProvider."""
    decls: list[str] = []
    call_args: list[str] = []
    idx = 0
    while idx < len(params):
        p = params[idx]
        ptype = " ".join(str(p.get("type") or "").split())
        clean = ptype.replace("const ", "").replace("struct ", "").strip()
        compact_type = ptype.replace(" ", "")
        vname = f"{prefix}_{idx}"

        # Detect (pointer, length) pair
        if (
            ("*" in clean and any(t in clean for t in ("uint8_t", "char", "void", "unsigned char", "byte")))
            and idx + 1 < len(params)
            and any(
                t in str(params[idx + 1].get("type") or "")
                for t in ("size_t", "int", "uint32_t", "uint64_t", "ssize_t", "long")
            )
        ):
            buf_var = f"{vname}_buf"
            len_type = str(params[idx + 1].get("type") or "size_t").replace("const ", "").strip()
            decls.append(
                f"std::vector<uint8_t> {buf_var} = fdp.ConsumeBytes<uint8_t>(fdp.ConsumeIntegralInRange<size_t>(0, 4096));"
            )
            if "uint8_t" in ptype or "unsigned char" in ptype:
                ptr_expr = f"{buf_var}.data()"
            elif "void" in ptype and "const" not in ptype:
                ptr_expr = f"static_cast<void*>({buf_var}.data())"
            elif "void" in ptype:
                ptr_expr = f"static_cast<const void*>({buf_var}.data())"
            elif "const" not in ptype and "char" in ptype:
                decls.append(f"{buf_var}.push_back(0);")
                ptr_expr = f"reinterpret_cast<char*>({buf_var}.data())"
            else:
                ptr_expr = f"reinterpret_cast<{ptype}>({buf_var}.data())"
            call_args.append(ptr_expr)
            call_args.append(f"static_cast<{len_type}>({buf_var}.size())")
            idx += 2
            continue

        if compact_type in {"constchar*", "charconst*"}:
            decls.append(f"std::string {vname}_cstr = fdp.ConsumeRandomLengthString(1024);")
            call_args.append(f"{vname}_cstr.c_str()")
        elif "string_view" in clean:
            decls.append(f"std::string {vname}_str = fdp.ConsumeRandomLengthString(2048);")
            call_args.append(f"std::string_view({vname}_str)")
        elif "string" in clean:
            decls.append(f"std::string {vname} = fdp.ConsumeRandomLengthString(2048);")
            call_args.append(vname)
        elif "vector<uint8_t>" in clean.replace(" ", ""):
            decls.append(f"std::vector<uint8_t> {vname} = fdp.ConsumeBytes<uint8_t>(fdp.ConsumeIntegralInRange<size_t>(0, 4096));")
            call_args.append(vname)
        elif clean in {"bool", "_Bool"}:
            decls.append(f"bool {vname} = fdp.ConsumeBool();")
            call_args.append(vname)
        elif clean in {"float", "double"}:
            decls.append(f"{clean} {vname} = fdp.ConsumeFloatingPoint<{clean}>();")
            call_args.append(vname)
        elif any(
            clean == it
            for it in (
                "int", "unsigned", "unsigned int", "long", "unsigned long", "long long",
                "unsigned long long", "short", "unsigned short", "size_t", "ssize_t",
                "int8_t", "uint8_t", "int16_t", "uint16_t", "int32_t", "uint32_t",
                "int64_t", "uint64_t", "char", "signed char", "unsigned char",
            )
        ):
            decls.append(f"{clean} {vname} = fdp.ConsumeIntegral<{clean}>();")
            call_args.append(vname)
        elif clean.endswith("*") and "const" not in ptype:
            base_t = clean[:-1].strip()
            decls.append(f"{base_t} {vname}_storage{{}};")
            call_args.append(f"&{vname}_storage")
        elif clean.endswith("&") and "const" not in ptype:
            base_t = clean[:-1].strip()
            decls.append(f"{base_t} {vname}_ref{{}};")
            call_args.append(f"{vname}_ref")
        else:
            base_t = clean.rstrip("&").strip()
            decls.append(f"{base_t} {vname}{{}};")
            call_args.append(vname)
        idx += 1
    return decls, call_args


def libfuzzer_fdp_source(adapter: dict[str, Any]) -> str:
    headers = string_list(adapter.get("headers", []), "adapter.headers")
    extra_std = ["<string>", "<string_view>", "<vector>"]
    all_headers = list(dict.fromkeys([*extra_std, *headers]))
    setup = string_list(adapter.get("setup", []), "adapter.setup")
    teardown = string_list(adapter.get("teardown", []), "adapter.teardown")
    body: list[str] = ["  FuzzedDataProvider fdp(data, size);"]
    body.extend(f"  {line}" for line in setup)

    if adapter.get("class") and isinstance(adapter.get("methods"), list) and adapter["methods"]:
        cls = str(adapter["class"])
        ctor_args = str(adapter.get("constructorArgs") or "").strip()
        body.append(f"  {cls} instance({ctor_args});" if ctor_args else f"  {cls} instance{{}};")
        max_steps = int(adapter.get("maxSteps") or 32)
        methods = adapter["methods"]
        body.append(f"  const size_t max_ops = fdp.ConsumeIntegralInRange<size_t>(1, {max_steps});")
        body.append("  for (size_t step = 0; step < max_ops && fdp.remaining_bytes() > 0; ++step) {")
        body.append(f"    switch (fdp.ConsumeIntegralInRange<size_t>(0, {len(methods) - 1})) {{")
        for m_idx, method in enumerate(methods):
            mname = str(method["name"])
            mparams = method.get("parameters", [])
            decls, cargs = _render_fdp_args(mparams, prefix=f"m{m_idx}")
            body.append(f"      case {m_idx}: {{")
            for d in decls:
                body.append(f"        {d}")
            body.append(f"        (void)instance.{mname}({', '.join(cargs)});")
            body.append("        break;")
            body.append("      }")
        body.append("    }")
        body.append("  }")
    else:
        fn = str(adapter.get("function") or "").strip()
        if not fn:
            raise HarnessSynthesisError("libfuzzer-fdp requires adapter.function or adapter.class")
        params = adapter.get("parameters", [])
        if not isinstance(params, list):
            raise HarnessSynthesisError("adapter.parameters must be a list")
        decls, cargs = _render_fdp_args(params)
        for d in decls:
            body.append(f"  {d}")
        body.append(f"  (void){fn}({', '.join(cargs)});")

    body.extend(f"  {line}" for line in teardown)
    c_linkage = set(string_list(adapter.get("cLinkageHeaders", []), "adapter.cLinkageHeaders"))
    normal_headers = [header for header in all_headers if header not in c_linkage]
    rendered_headers = include_lines(normal_headers)
    if c_linkage:
        rendered_headers += (
            "\nextern \"C\" {\n"
            + include_lines(sorted(c_linkage), include_defaults=False)
            + "\n}"
        )
    return (
        rendered_headers
        + "\n"
        + FALLBACK_FDP_SHIM
        + "\nextern \"C\" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {\n"
        + "\n".join(body)
        + "\n  return 0;\n}\n"
    )


def cargo_fuzz_source(adapter: dict[str, Any]) -> str:
    crate = str(adapter.get("crateName") or "").strip()
    fn = str(adapter.get("function") or "").strip()
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", crate) or not re.fullmatch(
        r"[A-Za-z_][A-Za-z0-9_:]*", fn
    ):
        raise HarnessSynthesisError("cargo-fuzz requires safe crateName and function identifiers")
    params = adapter.get("parameters", [{"name": "data", "type": "&[u8]"}])
    if len(params) == 1 and str(params[0].get("type", "")).replace(" ", "") == "&[u8]":
        return (
            "#![no_main]\n"
            "use libfuzzer_sys::fuzz_target;\n\n"
            "fuzz_target!(|data: &[u8]| {\n"
            f"    let _ = {crate}::{fn}(data);\n"
            "});\n"
        )
    if len(params) == 1 and str(params[0].get("type", "")).replace(" ", "") == "&str":
        return (
            "#![no_main]\n"
            "use libfuzzer_sys::fuzz_target;\n\n"
            "fuzz_target!(|data: &[u8]| {\n"
            "    if let Ok(s) = std::str::from_utf8(data) {\n"
            f"        let _ = {crate}::{fn}(s);\n"
            "    }\n"
            "});\n"
        )
    unstructured_lines: list[str] = ["    let mut u = arbitrary::Unstructured::new(data);"]
    call_vars: list[str] = []
    for idx, p in enumerate(params):
        ptype = str(p.get("type") or "&[u8]").strip()
        v = f"arg_{idx}"
        if ptype.replace(" ", "") == "&[u8]":
            unstructured_lines.append(f"    let Ok({v}) = u.bytes(u.len().min(1024)) else {{ return; }};")
            call_vars.append(v)
        elif ptype.replace(" ", "") == "&str":
            unstructured_lines.append(f"    let Ok({v}_s) = String::arbitrary(&mut u) else {{ return; }};")
            call_vars.append(f"&{v}_s")
        else:
            clean_t = ptype.lstrip("&").replace("mut ", "").strip()
            unstructured_lines.append(f"    let Ok({v}): Result<{clean_t}, _> = u.arbitrary() else {{ return; }};")
            call_vars.append(f"&{v}" if ptype.startswith("&") else v)
    return (
        "#![no_main]\n"
        "use arbitrary::Arbitrary;\n"
        "use libfuzzer_sys::fuzz_target;\n\n"
        "fuzz_target!(|data: &[u8]| {\n"
        + "\n".join(unstructured_lines)
        + f"\n    let _ = {crate}::{fn}({', '.join(call_vars)});\n"
        "});\n"
    )


def fuzzilli_profile_source(adapter: dict[str, Any]) -> str:
    name = str(adapter.get("name") or "KrineonAutoProfile")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
        raise HarnessSynthesisError("adapter.name must be a Swift identifier")
    constructors = string_list(adapter.get("constructors", []), "adapter.constructors", maximum=32)
    operations = string_list(adapter.get("operations", ["trigger"]), "adapter.operations", maximum=64)
    lines = [
        f"// Synthesized Fuzzilli CodeGenerator + ProgramTemplate for {name}",
        f"let {name}Generator = CodeGenerator(\"{name}Generator\", inputs: .preferred(.object())) {{ b, obj in",
    ]
    for ctor in constructors:
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", ctor):
            lines.append(f"    let c_{ctor} = b.loadBuiltin(\"{ctor}\")")
            lines.append(f"    let inst_{ctor} = b.construct(c_{ctor}, withArgs: [])")
    for op in operations:
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", op):
            lines.append(f"    let _ = b.callMethod(\"{op}\", on: obj, withArgs: [b.loadInt(0)])")
    lines.extend(
        [
            "}",
            "",
            f"let {name}Template = ProgramTemplate(\"{name}Template\") {{ b in",
            "    b.buildPrefix()",
            "    b.build(n: 16, by: .generating)",
            "}",
        ]
    )
    return "\n".join(lines) + "\n"


def syzkaller_syzlang_source(adapter: dict[str, Any]) -> str:
    dev_path = str(adapter.get("devicePath") or "/dev/krineon_target")
    if not re.fullmatch(r"/dev/[A-Za-z0-9_./-]+", dev_path):
        raise HarnessSynthesisError(f"invalid devicePath: {dev_path}")
    tag = re.sub(r"[^A-Za-z0-9_]", "_", Path(dev_path).name)
    lines = [
        f"# Synthesized Syzkaller grammar for {dev_path}",
        f"resource fd_{tag}[fd]",
        f'openat${tag}(fd const[AT_FDCWD], file ptr[in, string["{dev_path}"]], flags flags[open_flags], mode const[0]) fd_{tag}',
    ]
    structs = adapter.get("structs", [])
    known_structs = {str(s.get("name")) for s in structs if isinstance(s, dict)}
    type_map = {
        "uint8_t": "int8", "__u8": "int8", "u8": "int8", "char": "int8",
        "uint16_t": "int16", "__u16": "int16", "u16": "int16", "short": "int16",
        "uint32_t": "int32", "__u32": "int32", "u32": "int32", "int": "int32", "unsigned int": "int32",
        "uint64_t": "int64", "__u64": "int64", "u64": "int64", "long": "intptr", "size_t": "len",
    }
    for ioctl in adapter.get("ioctls", []):
        if not isinstance(ioctl, dict):
            continue
        iname = str(ioctl.get("name") or "")
        macro = str(ioctl.get("macro") or "_IO")
        raw_arg = str(ioctl.get("argType") or "").replace("struct ", "").strip()
        direction = "in" if macro == "_IOW" else ("out" if macro == "_IOR" else "inout")
        if not raw_arg or macro == "_IO":
            arg_spec = "arg intptr"
        elif raw_arg in known_structs:
            arg_spec = f"arg ptr[{direction}, {raw_arg}]"
        else:
            syz_t = type_map.get(raw_arg, "array[int8]")
            arg_spec = f"arg ptr[{direction}, {syz_t}]"
        lines.append(f"ioctl${iname}(fd fd_{tag}, cmd const[{iname}], {arg_spec})")
    lines.append("")
    for st in structs:
        if not isinstance(st, dict):
            continue
        sname = str(st.get("name") or "")
        lines.append(f"{sname} {{")
        for f in st.get("fields", []):
            fname = str(f.get("name") or "field")
            ftype = str(f.get("type") or "uint32_t").replace("struct ", "").strip()
            base_syz = type_map.get(ftype, "intptr" if "*" in ftype else "int32")
            if f.get("count"):
                lines.append(f"    {fname} array[{base_syz}, {f['count']}]")
            else:
                lines.append(f"    {fname} {base_syz}")
        lines.append("}")
    return "\n".join(lines) + "\n"


def libfuzzer_source(adapter: dict[str, Any]) -> str:
    headers = string_list(adapter.get("headers", []), "adapter.headers")
    setup = string_list(adapter.get("setup", []), "adapter.setup")
    teardown = string_list(adapter.get("teardown", []), "adapter.teardown")
    call = str(adapter.get("call") or "").strip()
    if not call or len(call) > 8192:
        raise HarnessSynthesisError("adapter.call is required and bounded to 8192 characters")
    if "{data}" not in call and "{size}" not in call:
        raise HarnessSynthesisError("adapter.call must reference {data} or {size}")
    call = call.replace("{data}", "data").replace("{size}", "size")
    body = [*(f"  {line}" for line in setup), f"  {call}", *(f"  {line}" for line in teardown)]
    return (
        include_lines(headers)
        + "\n\nextern \"C\" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {\n"
        + "\n".join(body)
        + "\n  return 0;\n}\n"
    )


def libfuzzer_custom_mutator_source(adapter: dict[str, Any]) -> str:
    source = libfuzzer_source(adapter)
    tokens = adapter.get("dictionaryTokensHex")
    if not isinstance(tokens, list) or not 1 <= len(tokens) <= 256:
        raise HarnessSynthesisError("adapter.dictionaryTokensHex must contain 1..256 hex tokens")
    arrays = []
    entries = []
    for index, raw in enumerate(tokens):
        value = str(raw)
        if not re.fullmatch(r"(?:[0-9a-fA-F]{2}){1,128}", value):
            raise HarnessSynthesisError(f"dictionary token {index} must be 1..128 bytes of hex")
        octets = ", ".join(f"0x{value[offset:offset + 2]}" for offset in range(0, len(value), 2))
        arrays.append(f"static const uint8_t kToken{index}[] = {{{octets}}};")
        entries.append(f"  {{kToken{index}, sizeof(kToken{index})}},")
    mutator = """

extern "C" size_t LLVMFuzzerMutate(uint8_t*, size_t, size_t);
struct KrineonToken { const uint8_t* data; size_t size; };
%s
static const KrineonToken kKrineonTokens[] = {
%s
};

extern "C" size_t LLVMFuzzerCustomMutator(
    uint8_t* data, size_t size, size_t max_size, unsigned int seed) {
  size = LLVMFuzzerMutate(data, size, max_size);
  const KrineonToken& token = kKrineonTokens[seed %% (sizeof(kKrineonTokens) / sizeof(kKrineonTokens[0]))];
  if (token.size > max_size) return size;
  const size_t limit = size + token.size <= max_size ? size : max_size - token.size;
  const size_t offset = limit == 0 ? 0 : seed %% (limit + 1);
  if (offset + token.size > size) size = offset + token.size;
  for (size_t i = 0; i < token.size; ++i) data[offset + i] = token.data[i];
  return size;
}
""" % ("\n".join(arrays), "\n".join(entries))
    return source + mutator


def state_sequence_source(adapter: dict[str, Any]) -> str:
    headers = string_list(adapter.get("headers", []), "adapter.headers")
    setup = string_list(adapter.get("setup", []), "adapter.setup")
    teardown = string_list(adapter.get("teardown", []), "adapter.teardown")
    transitions = adapter.get("transitions")
    if not isinstance(transitions, list) or not 1 <= len(transitions) <= 255:
        raise HarnessSynthesisError("adapter.transitions must contain 1..255 reviewed transitions")
    cases: list[str] = []
    for index, transition in enumerate(transitions):
        if not isinstance(transition, dict):
            raise HarnessSynthesisError("each transition must be an object")
        name = str(transition.get("name") or f"transition-{index}")
        code = str(transition.get("code") or "").strip()
        if not code or len(code) > 4096:
            raise HarnessSynthesisError(f"transition {name!r} needs bounded reviewed code")
        cases.append(f"      case {index}: {{ {code} break; }}")
    maximum = int(adapter.get("maxSteps") or 64)
    if not 1 <= maximum <= 4096:
        raise HarnessSynthesisError("adapter.maxSteps must be between 1 and 4096")
    source = include_lines(headers) + "\n\n"
    source += "extern \"C\" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {\n"
    source += "\n".join(f"  {line}" for line in setup) + ("\n" if setup else "")
    source += f"  const size_t steps = size < {maximum} ? size : {maximum};\n"
    source += "  for (size_t i = 0; i < steps; ++i) {\n"
    source += f"    switch (data[i] % {len(cases)}) {{\n" + "\n".join(cases)
    source += "\n    }\n  }\n"
    source += "\n".join(f"  {line}" for line in teardown) + ("\n" if teardown else "")
    source += "  return 0;\n}\n"
    return source


def fuzztest_source(adapter: dict[str, Any]) -> str:
    headers = string_list(adapter.get("headers", []), "adapter.headers")
    message_type = str(adapter.get("messageType") or "")
    function = str(adapter.get("function") or "")
    if not IDENTIFIER.fullmatch(message_type) or not IDENTIFIER.fullmatch(function):
        raise HarnessSynthesisError("adapter.messageType and adapter.function must be identifiers")
    target = str(adapter.get("targetName") or "SequenceStateMachine")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", target):
        raise HarnessSynthesisError("adapter.targetName must be a C++ identifier")
    return (
        include_lines([*headers, "fuzztest/fuzztest.h"])
        + f"\n\nvoid {target}(const {message_type}& sequence) {{\n  {function}(sequence);\n}}\n\n"
        + f"FUZZ_TEST(KrineonStateSequence, {target});\n"
    )


def fuzzilli_template(adapter: dict[str, Any]) -> str:
    name = str(adapter.get("name") or "KrineonStateSequence")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
        raise HarnessSynthesisError("adapter.name must be a Swift identifier")
    operations = string_list(adapter.get("operations", []), "adapter.operations", maximum=128)
    if not operations:
        raise HarnessSynthesisError("adapter.operations must not be empty")
    weights = adapter.get("weights", {})
    if not isinstance(weights, dict):
        raise HarnessSynthesisError("adapter.weights must be an object")
    statements = []
    for operation in operations:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", operation):
            raise HarnessSynthesisError(f"invalid operation name: {operation}")
        weight = int(weights.get(operation, 1))
        if not 1 <= weight <= 1000:
            raise HarnessSynthesisError(f"invalid operation weight for {operation}")
        statements.append(f'    ("{operation}", {weight}),')
    return (
        "// Generated registration fragment; bind operation names in the reviewed profile.\n"
        f"let {name} = ProgramTemplate(\n"
        f'  name: "{name}",\n'
        "  operations: [\n"
        + "\n".join(statements)
        + "\n  ]\n)\n"
    )


def harness_extension(kind: str) -> str:
    if kind in {"fuzzilli-template", "fuzzilli-profile"}:
        return ".swift"
    if kind == "cargo-fuzz":
        return ".rs"
    if kind == "syzkaller-syzlang":
        return ".txt"
    return ".cc"


def synthesize(
    candidate: dict[str, Any], spec: dict[str, Any], source_root: Path
) -> tuple[str, dict[str, Any]]:
    if candidate.get("schemaVersion") != 1 or spec.get("schemaVersion") != 1:
        raise HarnessSynthesisError("candidate and spec schemaVersion must be 1")
    source = candidate.get("source")
    if not isinstance(source, dict):
        raise HarnessSynthesisError("candidate.source is required")
    source_path = safe_relative(source_root, source.get("path"), "candidate.source.path")
    expected = str(source.get("sha256") or "")
    observed = sha256_file(source_path)
    if expected and expected != observed:
        raise HarnessSynthesisError("candidate source hash changed")
    kind = str(spec.get("kind") or "")
    if kind not in KINDS:
        raise HarnessSynthesisError(f"spec.kind must be one of {', '.join(sorted(KINDS))}")

    abi_inferred = False
    adapter = spec.get("adapter")
    if adapter is None or spec.get("autoDiscoverAbi") is True:
        discovered = discover_target_abi(source_root, source_path, spec)
        if isinstance(adapter, dict):
            merged = dict(discovered)
            merged.update(adapter)
            adapter = merged
        else:
            adapter = discovered
        abi_inferred = True
    if not isinstance(adapter, dict):
        raise HarnessSynthesisError("spec.adapter must be an object or autoDiscoverAbi enabled")

    renderers = {
        "libfuzzer": libfuzzer_source,
        "libfuzzer-custom-mutator": libfuzzer_custom_mutator_source,
        "libfuzzer-fdp": libfuzzer_fdp_source,
        "state-sequence": state_sequence_source,
        "fuzztest-protobuf": fuzztest_source,
        "cargo-fuzz": cargo_fuzz_source,
        "fuzzilli-template": fuzzilli_template,
        "fuzzilli-profile": fuzzilli_profile_source,
        "syzkaller-syzlang": syzkaller_syzlang_source,
    }
    rendered = renderers[kind](adapter)
    manifest = {
        "schemaVersion": 1,
        "producer": "krineon-harness-synthesizer",
        "candidateId": str(candidate.get("id") or "unidentified-candidate"),
        "kind": kind,
        "source": {
            "path": source_path.relative_to(source_root).as_posix(),
            "sha256": observed,
            "line": int(source.get("line") or 0),
        },
        "adapter": adapter if abi_inferred else None,
        "adapterSha256": sha256_text(json.dumps(adapter, sort_keys=True, separators=(",", ":"))),
        "harnessSha256": sha256_text(rendered),
        "abiInferred": abi_inferred,
        "reviewRequired": not abi_inferred,
        "compileVerification": "separate-runtime-record-required",
    }
    return rendered, manifest


def write_supporting_files(kind: str, adapter: dict[str, Any] | None, output_dir: Path) -> None:
    if kind == "cargo-fuzz" and isinstance(adapter, dict):
        crate = str(adapter.get("crateName") or "target_crate")
        crate_path = str(adapter.get("cratePath") or "..")
        cargo_toml = (
            "[package]\n"
            f'name = "{crate}-fuzz"\n'
            'version = "0.0.0"\n'
            'publish = false\n'
            'edition = "2021"\n\n'
            "[package.metadata]\n"
            "cargo-fuzz = true\n\n"
            "[dependencies]\n"
            'libfuzzer-sys = "0.4"\n'
            'arbitrary = { version = "1", features = ["derive"] }\n'
            f'{crate} = {{ path = "{crate_path}" }}\n\n'
            "[[bin]]\n"
            'name = "harness"\n'
            'path = "harness.rs"\n'
            "test = false\n"
            "doc = false\n"
        )
        (output_dir / "Cargo.toml").write_text(cargo_toml, encoding="utf-8")
    elif kind == "syzkaller-syzlang" and isinstance(adapter, dict):
        dev = str(adapter.get("devicePath") or "/dev/krineon_target")
        c_repro = (
            "#include <fcntl.h>\n"
            "#include <stdint.h>\n"
            "#include <sys/ioctl.h>\n"
            "#include <unistd.h>\n\n"
            "int main(int argc, char** argv) {\n"
            f'  int fd = open("{dev}", O_RDWR);\n'
            "  if (fd < 0) return 0;\n"
            "  uint8_t buf[256] = {0};\n"
            "  if (argc > 1) read(STDIN_FILENO, buf, sizeof(buf));\n"
            "  ioctl(fd, 0, buf);\n"
            "  close(fd);\n"
            "  return 0;\n"
            "}\n"
        )
        (output_dir / "kernel_repro.c").write_text(c_repro, encoding="utf-8")


def compile_recipe(
    campaign: Path,
    output_dir: Path,
    spec: dict[str, Any],
    manifest: dict[str, Any],
    harness_name: str,
    source_root: Path | None = None,
) -> tuple[Path, dict[str, Any]]:
    build = spec.get("build")
    if not isinstance(build, dict):
        raise HarnessSynthesisError("spec.build is required to prepare a compile recipe")
    sandbox_mode = str(build.get("sandboxMode") or "docker-offline")
    image = str(build.get("image") or "")
    if sandbox_mode in {"docker-offline", "docker-build"} and not IMAGE_DIGEST.fullmatch(image):
        raise HarnessSynthesisError("spec.build.image must be digest-pinned")
    command = string_list(build.get("command"), "spec.build.command")
    if not command or not any("{harness}" in item for item in command):
        raise HarnessSynthesisError("spec.build.command must reference {harness}")
    campaign_resolved = campaign.resolve()
    output_resolved = output_dir.resolve()
    try:
        output_resolved.relative_to(campaign_resolved)
    except ValueError as exc:
        raise HarnessSynthesisError("output directory must be inside the campaign") from exc
    explicit_workspace = build.get("workspace")
    workspace_path = output_resolved
    if explicit_workspace:
        candidate_ws = (campaign_resolved / str(explicit_workspace)).resolve()
        try:
            candidate_ws.relative_to(campaign_resolved)
        except ValueError as exc:
            raise HarnessSynthesisError("spec.build.workspace must stay inside the campaign") from exc
        workspace_path = candidate_ws
    elif source_root is not None:
        source_resolved = source_root.resolve()
        try:
            source_resolved.relative_to(campaign_resolved)
            output_resolved.relative_to(source_resolved)
            workspace_path = source_resolved
        except ValueError:
            workspace_path = output_resolved
    workspace = workspace_path.relative_to(campaign_resolved).as_posix()
    harness_rel = (output_resolved / harness_name).relative_to(workspace_path).as_posix()
    manifest_rel = (output_resolved / "manifest.json").relative_to(workspace_path).as_posix()
    command = [item.replace("{harness}", f"/workspace/{harness_rel}") for item in command]
    sandbox_cfg: dict[str, Any] = {
        "mode": sandbox_mode,
        "image": image,
        "timeoutSeconds": int(build.get("timeoutSeconds") or 600),
        "memoryMb": int(build.get("memoryMb") or 2048),
        "cpus": float(build.get("cpus") or 2),
        "pids": int(build.get("pids") or 256),
    }
    if sandbox_mode in {"docker-build", "local-build"}:
        sandbox_cfg["buildVolume"] = str(build.get("buildVolume") or "harness-build")
        sandbox_cfg["cacheMounts"] = build.get("cacheMounts", [{"name": "ccache"}, {"name": "cargo"}])
    recipe = {
        "schemaVersion": 1,
        "tier": "explore",
        "recipeId": "compile-" + manifest["harnessSha256"][:20],
        "taskId": str(build.get("taskId") or "harness-synthesis"),
        "workerId": str(build.get("workerId") or "coordinator"),
        "sessionId": str(build.get("sessionId") or "harness-synthesis"),
        "workspace": workspace,
        "command": command,
        "environment": build.get("environment", {}),
        "sandbox": sandbox_cfg,
        "network": {"mode": "none"},
        "targetHashes": {
            harness_rel: manifest["harnessSha256"],
            manifest_rel: sha256_file(output_dir / "manifest.json"),
        },
        "assertions": {"exitCode": 0},
        "alternateObserver": None,
    }
    path = output_dir / "compile-recipe.json"
    path.write_text(json.dumps(recipe, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path, recipe


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("spec", type=Path)
    parser.add_argument("source_root", type=Path)
    parser.add_argument("output_dir", type=Path)
    parser.add_argument("--campaign", type=Path)
    parser.add_argument("--prepare-compile", action="store_true")
    parser.add_argument("--run-compile", action="store_true")
    parser.add_argument("--repair-loop", action="store_true", help="iteratively repair compiler/linker errors and zero-coverage plateaus")
    parser.add_argument("--max-iterations", type=int, default=6)
    parser.add_argument("--repair-agent-cmd", help="optional external LLM repair command")
    args = parser.parse_args(argv)
    try:
        candidate = read_object(args.candidate.resolve())
        spec = read_object(args.spec.resolve())
        source_root = args.source_root.resolve()
        output = args.output_dir.resolve()
        output.mkdir(parents=True, exist_ok=True)
        rendered, manifest = synthesize(candidate, spec, source_root)
        kind = str(spec.get("kind") or "")
        harness_name = "harness" + harness_extension(kind)
        harness_file = output / harness_name
        harness_file.write_text(rendered, encoding="utf-8")
        write_supporting_files(kind, manifest.get("adapter") or spec.get("adapter"), output)
        (output / "manifest.json").write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

        if args.repair_loop:
            try:
                from build_repair_loop import run_harness_repair_loop
            except ModuleNotFoundError:
                from scripts.build_repair_loop import run_harness_repair_loop
            repair_result = run_harness_repair_loop(
                harness_path=harness_file,
                source_root=source_root,
                output_dir=output,
                candidate=candidate,
                spec=spec,
                campaign=args.campaign.resolve() if args.campaign else None,
                max_iterations=args.max_iterations,
                repair_agent_cmd=args.repair_agent_cmd,
            )
            print(json.dumps(repair_result, indent=2))
            return 0 if repair_result.get("compileVerified") else 1

        recipe_path = None
        compiled_recipe: dict[str, Any] = {}
        if args.prepare_compile or args.run_compile:
            if args.campaign is None:
                raise HarnessSynthesisError("compile preparation requires --campaign")
            recipe_path, compiled_recipe = compile_recipe(
                args.campaign.resolve(),
                output,
                spec,
                manifest,
                harness_name,
                source_root=source_root,
            )
        runtime_result = None
        compile_verified = False
        if args.run_compile:
            assert args.campaign is not None and recipe_path is not None
            runtime = Path(__file__).with_name("runtime_plane.py")
            subprocess.run(
                [
                    sys.executable,
                    str(runtime),
                    "session-create",
                    str(args.campaign.resolve()),
                    "--session",
                    str(compiled_recipe["sessionId"]),
                    "--task",
                    str(compiled_recipe["taskId"]),
                    "--worker",
                    str(compiled_recipe["workerId"]),
                    "--agent",
                    f"harness-synthesizer:{compiled_recipe['workerId']}",
                    "--provider",
                    "local",
                    "--model",
                    "harness-synthesizer",
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
            )
            relative = recipe_path.relative_to(args.campaign.resolve())
            completed = subprocess.run(
                [sys.executable, str(runtime), "run", str(args.campaign.resolve()), str(relative)],
                check=False,
                capture_output=True,
                text=True,
                timeout=7500,
            )
            runtime_result = (
                json.loads(completed.stdout)
                if completed.stdout.strip()
                else {
                    "returnCode": completed.returncode,
                    "stderr": completed.stderr[-2000:],
                }
            )
            compile_verified = bool(
                completed.returncode == 0 and runtime_result.get("state") == "passed"
            )
            compile_record = {
                "schemaVersion": 1,
                "producer": "krineon-harness-synthesizer",
                "manifestSha256": sha256_file(output / "manifest.json"),
                "recipeSha256": sha256_file(recipe_path),
                "compileVerified": compile_verified,
                "runtime": runtime_result,
            }
            (output / "compile-result.json").write_text(
                json.dumps(compile_record, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
        print(
            json.dumps(
                {
                    "output": str(output),
                    "manifest": manifest,
                    "compileVerified": compile_verified if args.run_compile else None,
                },
                indent=2,
            )
        )
        return 0 if not args.run_compile or compile_verified else 1
    except (
        OSError,
        ValueError,
        json.JSONDecodeError,
        HarnessSynthesisError,
        subprocess.TimeoutExpired,
    ) as exc:
        print(f"harness-synthesizer: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
