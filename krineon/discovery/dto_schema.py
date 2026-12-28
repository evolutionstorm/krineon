"""AST DTO Schema Extraction for Pydantic, Zod, TypeScript interfaces, Go JSON structs, and GraphQL SDL.

Generates schema-valid JSON request payloads directly from source code when OpenAPI specs are
absent or incomplete, eliminating 400/422 validation rejections at step 1 of ``explore_flow``.
Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

from krineon.discovery.cleanroom import is_cleanroom_excluded

_ZOD_OBJECT_RE = re.compile(
    r"""(?:export\s+)?(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*z\.object\s*\(\s*\{([^{}]{1,4000})\}\s*\)""",
    re.DOTALL,
)
_TS_INTERFACE_RE = re.compile(
    r"""(?:export\s+)?(?:interface|type)\s+([A-Za-z_]\w*)\s*(?:=\s*)?\{([^{}]{1,4000})\}""",
    re.DOTALL,
)
_GO_STRUCT_RE = re.compile(
    r"""type\s+([A-Za-z_]\w*)\s+struct\s*\{([^{}]{1,4000})\}""",
    re.DOTALL,
)
_GQL_INPUT_RE = re.compile(
    r"""input\s+([A-Za-z_]\w*)\s*\{([^{}]{1,4000})\}""",
    re.DOTALL,
)


def _sample_for_type(
    field_name: str,
    type_hint: str,
    schemas: dict[str, dict[str, Any]],
    *,
    constraints: dict[str, Any] | None = None,
    depth: int = 0,
) -> Any:
    c = constraints or {}
    if "default" in c and c["default"] is not None:
        return c["default"]
    if isinstance(c.get("enum"), list) and c["enum"]:
        return c["enum"][0]

    low_name = field_name.lower()
    raw = type_hint.strip()
    low = raw.lower()

    # Unwrap Optional / nullable / NonNull markers
    raw_clean = re.sub(r"^(?:Optional|Nullable)\[(.+)\]$", r"\1", raw).rstrip("!?").strip()
    if "|" in raw_clean and not raw_clean.startswith(("'", '"')):
        parts = [p.strip() for p in raw_clean.split("|") if p.strip().lower() not in {"null", "undefined", "none"}]
        if parts:
            if parts[0].startswith(("'", '"')):
                return parts[0].strip("'\"")
            raw_clean = parts[0]
            low = raw_clean.lower()

    # Arrays / lists
    arr_m = re.match(r"^(?:list|List|Array|Sequence)\[(.+)\]$", raw_clean) or re.match(r"^\[(.+)\]$", raw_clean)
    if arr_m or raw_clean.endswith("[]") or raw_clean.startswith("[]"):
        inner = arr_m.group(1) if arr_m else (raw_clean[:-2] if raw_clean.endswith("[]") else raw_clean[2:])
        if depth < 2:
            return [_sample_for_type(field_name, inner, schemas, depth=depth + 1)]
        return []

    # Nested known DTO schema
    base_name = raw_clean.lstrip("*").split(".")[-1]
    if base_name in schemas and depth < 2:
        return sample_from_dto(schemas, base_name, depth=depth + 1)

    if any(k in low for k in ("bool", "boolean")):
        return True
    if any(k in low for k in ("float", "double", "decimal", "number")) and "int" not in low:
        val = max(float(c.get("ge", 0.0)), float(c.get("gt", 0.0)) + 1.0, 10.5)
        return round(val, 2)
    if re.search(r"\b(?:u?int(?:8|16|32|64)?|int|integer|long|short|positiveint|nonnegativeint)\b", low):
        lo = int(c.get("ge", 0))
        if "gt" in c:
            lo = max(lo, int(c["gt"]) + 1)
        return max(lo, 10)
    if "email" in low or "email" in low_name or c.get("format") == "email":
        return "{phase}@krineon.test"
    if "uuid" in low or low_name.endswith("uuid") or c.get("format") == "uuid":
        return "00000000-0000-4000-8000-000000000001"
    if "url" in low or "uri" in low or low_name.endswith(("url", "uri")):
        return "https://krineon.test/{phase}"
    if "date" in low or "time" in low or low_name.endswith(("_at", "date", "time")):
        return "2026-01-01T00:00:00Z"
    if "pass" in low_name or "secret" in low_name:
        min_len = int(c.get("min_length", 0))
        base = "Pw-{phase}-1234!"
        return base + ("x" * max(0, min_len - len(base)))
    if "role" in low_name:
        return "member"
    if "currency" in low_name:
        return "USD"
    min_len = int(c.get("min_length", 0))
    if min_len > 8:
        return "{phase}-" + ("a" * min_len)
    return "{phase}"


def _extract_python_dtos(text: str) -> dict[str, dict[str, Any]]:
    dtos: dict[str, dict[str, Any]] = {}
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return dtos
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        bases = {
            (b.id if isinstance(b, ast.Name) else b.attr if isinstance(b, ast.Attribute) else "")
            for b in node.bases
        }
        decs = {
            (d.id if isinstance(d, ast.Name) else d.func.id if isinstance(d, ast.Call) and isinstance(d.func, ast.Name) else "")
            for d in node.decorator_list
        }
        if not (bases & {"BaseModel", "SQLModel", "TypedDict", "Schema"} or decs & {"dataclass"}):
            continue
        fields: dict[str, dict[str, Any]] = {}
        for stmt in node.body:
            if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                fname = stmt.target.id
                if fname.startswith("_") or fname == "model_config":
                    continue
                ftype = ast.unparse(stmt.annotation)
                constraints: dict[str, Any] = {}
                if isinstance(stmt.value, ast.Constant) and stmt.value.value is not None:
                    constraints["default"] = stmt.value.value
                elif isinstance(stmt.value, ast.Call):
                    for kw in stmt.value.keywords:
                        if kw.arg in {"gt", "ge", "lt", "le", "min_length", "max_length"} and isinstance(kw.value, ast.Constant):
                            constraints[kw.arg] = kw.value.value
                        elif kw.arg == "default" and isinstance(kw.value, ast.Constant) and kw.value.value is not None:
                            constraints["default"] = kw.value.value
                # Literal["a", "b"] enum extraction
                lit_m = re.match(r"^Literal\[(.+)\]$", ftype)
                if lit_m:
                    lits = re.findall(r"""['"]([^'"]+)['"]""", lit_m.group(1))
                    if lits:
                        constraints["enum"] = lits
                fields[fname] = {"type": ftype, "constraints": constraints}
        if fields:
            dtos[node.name] = fields
    return dtos


def _extract_ts_zod_dtos(text: str) -> dict[str, dict[str, Any]]:
    dtos: dict[str, dict[str, Any]] = {}
    for match in _ZOD_OBJECT_RE.finditer(text):
        name, body = match.group(1), match.group(2)
        fields: dict[str, dict[str, Any]] = {}
        for line in body.splitlines():
            m = re.match(r"""^\s*["']?([A-Za-z_]\w*)["']?\s*:\s*z\.([A-Za-z_]\w*)\s*\(([^)]*)\)(.*)$""", line.strip().rstrip(","))
            if not m:
                continue
            fname, ztype, zargs, chain = m.group(1), m.group(2), m.group(3), m.group(4)
            constraints: dict[str, Any] = {}
            if ".email(" in chain:
                constraints["format"] = "email"
            if ".uuid(" in chain:
                constraints["format"] = "uuid"
            if min_m := re.search(r"\.min\(\s*(\d+)", chain):
                if ztype == "string":
                    constraints["min_length"] = int(min_m.group(1))
                else:
                    constraints["ge"] = int(min_m.group(1))
            if ".positive(" in chain:
                constraints["gt"] = 0
            if ztype == "enum":
                vals = re.findall(r"""['"]([^'"]+)['"]""", zargs)
                if vals:
                    constraints["enum"] = vals
            fields[fname] = {"type": "int" if ".int(" in chain else ztype, "constraints": constraints}
        if fields:
            dtos[name] = fields

    for match in _TS_INTERFACE_RE.finditer(text):
        name, body = match.group(1), match.group(2)
        if name in dtos:
            continue
        fields = {}
        for line in body.splitlines():
            m = re.match(r"""^\s*(?:readonly\s+)?["']?([A-Za-z_]\w*)["']?\??\s*:\s*([^;,\n]+)""", line.strip())
            if m and not m.group(2).strip().startswith("("):
                fields[m.group(1)] = {"type": m.group(2).strip(), "constraints": {}}
        if fields:
            dtos[name] = fields
    return dtos


def _extract_go_dtos(text: str) -> dict[str, dict[str, Any]]:
    dtos: dict[str, dict[str, Any]] = {}
    for match in _GO_STRUCT_RE.finditer(text):
        name, body = match.group(1), match.group(2)
        fields: dict[str, dict[str, Any]] = {}
        for line in body.splitlines():
            m = re.match(r"""^\s*([A-Z]\w*)\s+([^\s`]+)\s*`([^`]+)`""", line)
            if not m:
                continue
            go_name, go_type, tags = m.group(1), m.group(2), m.group(3)
            jm = re.search(r'json:"([^"]+)"', tags)
            if not jm:
                continue
            wire = jm.group(1).split(",")[0].strip()
            if not wire or wire == "-":
                continue
            constraints: dict[str, Any] = {}
            if vm := re.search(r'validate:"([^"]+)"', tags):
                vstr = vm.group(1)
                if "email" in vstr:
                    constraints["format"] = "email"
                if "uuid" in vstr:
                    constraints["format"] = "uuid"
                if gm := re.search(r"\b(?:min|gte)=(\d+)", vstr):
                    if "string" in go_type:
                        constraints["min_length"] = int(gm.group(1))
                    else:
                        constraints["ge"] = int(gm.group(1))
                if gm := re.search(r"\bgt=(\d+)", vstr):
                    constraints["gt"] = int(gm.group(1))
            fields[wire] = {"type": go_type, "constraints": constraints}
        if fields:
            dtos[name] = fields
    return dtos


def _extract_graphql_dtos(text: str) -> dict[str, dict[str, Any]]:
    dtos: dict[str, dict[str, Any]] = {}
    for match in _GQL_INPUT_RE.finditer(text):
        name, body = match.group(1), match.group(2)
        fields: dict[str, dict[str, Any]] = {}
        for line in body.splitlines():
            m = re.match(r"^\s*([A-Za-z_]\w*)\s*:\s*([\[\]A-Za-z0-9_!]+)", line.strip())
            if m:
                fields[m.group(1)] = {"type": m.group(2), "constraints": {}}
        if fields:
            dtos[name] = fields
    return dtos


def extract_dto_schemas(source_root: Path) -> dict[str, dict[str, Any]]:
    """Extract request/input DTO schemas from Pydantic, Zod, TS interfaces, Go json structs, and GraphQL SDL."""
    root = source_root.expanduser().resolve()
    schemas: dict[str, dict[str, Any]] = {}
    if not root.is_dir():
        return schemas
    for path in sorted(root.rglob("*"))[:600]:
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(root).as_posix()
        if is_cleanroom_excluded(rel, exclude_markdown=True):
            continue
        suf = path.suffix.lower()
        if suf not in {".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".go", ".graphql", ".gql"}:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")[:262144]
        except OSError:
            continue
        if suf == ".py":
            schemas.update(_extract_python_dtos(text))
        elif suf in {".ts", ".tsx", ".js", ".jsx", ".mjs"}:
            schemas.update(_extract_ts_zod_dtos(text))
        elif suf == ".go":
            schemas.update(_extract_go_dtos(text))
        elif suf in {".graphql", ".gql"}:
            schemas.update(_extract_graphql_dtos(text))
    return schemas


def sample_from_dto(schemas: dict[str, dict[str, Any]], dto_name: str, *, depth: int = 0) -> dict[str, Any]:
    """Build a schema-valid sample JSON object for ``dto_name``."""
    fields = schemas.get(dto_name) or {}
    return {
        fname: _sample_for_type(fname, str(meta.get("type") or "string"), schemas, constraints=meta.get("constraints"), depth=depth)
        for fname, meta in list(fields.items())[:16]
    }


def match_route_dto(text: str, match_pos: int, schemas: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    """Given a route registration match in source ``text``, resolve any referenced DTO schema nearby."""
    if not schemas:
        return None
    window = text[match_pos : match_pos + 900]
    for dto_name in sorted(schemas, key=len, reverse=True):
        if re.search(rf"\b{re.escape(dto_name)}\b", window):
            sample = sample_from_dto(schemas, dto_name)
            if sample:
                return sample
    return None
