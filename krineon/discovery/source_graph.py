"""Functions, the calls they make, and which calls are certain to have run before each one.

Python is read through ``ast``. The brace languages are read by a small scanner that follows blocks,
conditions, early returns and nested functions, but not types. Each call keeps the object it was
made on and the names in its arguments. ``CallGraph`` links calls to definitions and says which
names it could not resolve. Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import ast
import bisect
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

_TS_SUFFIX_LANG: dict[str, str] = {
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".go": "go",
    ".rs": "rust",
    ".py": "python",
}
_TS_PARSERS: dict[str, Any] = {}
_TS_MASK_TYPES = frozenset(
    {
        "comment",
        "line_comment",
        "block_comment",
        "string",
        "string_literal",
        "raw_string_literal",
        "interpreted_string_literal",
        "char_literal",
        "character_literal",
        "regex",
    }
)
_TS_TYPED_CONTAINERS = frozenset(
    {
        "parameter",
        "parameter_declaration",
        "required_parameter",
        "optional_parameter",
        "variable_declarator",
        "let_declaration",
        "declaration",
        "var_spec",
        "short_var_declaration",
        "field_declaration",
        "typed_parameter",
    }
)
_TS_IDENT_TYPES = frozenset({"identifier", "field_identifier", "shorthand_property_identifier_pattern"})
_TS_TYPE_TYPES = frozenset({"type_identifier", "qualified_type", "scoped_type_identifier"})
_TS_FN_SCOPE_TYPES = frozenset(
    {
        "function_definition",
        "function_declaration",
        "method_definition",
        "method_declaration",
        "function_item",
        "arrow_function",
        "function_expression",
        "closure_expression",
        "func_literal",
    }
)


def _get_ts_parser(suffix: str) -> Any | None:
    lang = _TS_SUFFIX_LANG.get(suffix)
    if not lang:
        return None
    if lang not in _TS_PARSERS:
        try:
            import tree_sitter_language_pack as tslp  # type: ignore[import-not-found]

            _TS_PARSERS[lang] = tslp.get_parser(lang)
        except Exception:
            _TS_PARSERS[lang] = None
    return _TS_PARSERS[lang]


def _ts_mask_and_types(rel: str, text: str) -> tuple[str | None, dict[str, str], list[tuple[int, int, dict[str, str]]]]:
    """Use Tree-sitter to mask comments/strings/regexes (preserving Rust lifetimes) and extract function-scoped var types.

    Returns ``(masked_text, file_level_var_types, [(start_line, end_line, fn_var_types), ...])``.
    """
    suffix = Path(rel).suffix.lower()
    parser = _get_ts_parser(suffix)
    if parser is None or len(text) > 262_144:
        return None, {}, []
    raw = text.encode("utf-8", errors="surrogateescape")
    try:
        tree = parser.parse(raw)
    except Exception:
        return None, {}, []
    buf = bytearray(raw)
    file_var_types: dict[str, str] = {}
    scoped_map: dict[tuple[int, int], dict[str, str]] = {}

    def _mask_span(start: int, end: int) -> None:
        for i in range(max(0, start), min(len(buf), end)):
            if buf[i] != 0x0A:
                buf[i] = 0x20

    def _first_text(node: Any, wanted: frozenset[str], *, max_depth: int = 4) -> str:
        stack_n = [(node, 0)]
        while stack_n:
            cur, depth = stack_n.pop()
            if cur.type in wanted:
                return raw[cur.start_byte : cur.end_byte].decode("utf-8", errors="ignore").strip()
            if depth < max_depth:
                for ch in reversed(cur.children):
                    stack_n.append((ch, depth + 1))
        return ""

    # Track enclosing function (start_line, end_line) on the traversal stack so local/param types stay function-scoped!
    stack: list[tuple[Any, tuple[int, int] | None]] = [(tree.root_node, None)]
    while stack:
        node, fn_span = stack.pop()
        ntype = node.type
        if ntype in _TS_MASK_TYPES:
            _mask_span(node.start_byte, node.end_byte)
            continue
        if ntype == "template_string":
            pos = node.start_byte
            for ch in node.children:
                if ch.type == "template_substitution":
                    _mask_span(pos, ch.start_byte)
                    stack.append((ch, fn_span))
                    pos = ch.end_byte
            _mask_span(pos, node.end_byte)
            continue
        next_span = fn_span
        if ntype in _TS_FN_SCOPE_TYPES:
            next_span = (node.start_point[0] + 1, node.end_point[0] + 1)
            scoped_map.setdefault(next_span, {})
        if ntype in _TS_TYPED_CONTAINERS:
            vname = ""
            tname = ""
            for ch in node.children:
                if not vname and ch.type in _TS_IDENT_TYPES:
                    vname = raw[ch.start_byte : ch.end_byte].decode("utf-8", errors="ignore").strip()
                elif not vname and ch.type in {"pointer_declarator", "init_declarator", "reference_declarator"}:
                    vname = _first_text(ch, _TS_IDENT_TYPES)
                if not tname and ch.type in _TS_TYPE_TYPES:
                    tname = raw[ch.start_byte : ch.end_byte].decode("utf-8", errors="ignore").strip()
                elif not tname and ch.type in {
                    "type_annotation",
                    "pointer_type",
                    "reference_type",
                    "generic_type",
                    "slice_type",
                    "new_expression",
                    "composite_literal",
                    "unary_expression",
                }:
                    cand = _first_text(ch, _TS_TYPE_TYPES)
                    if not cand and ch.type == "new_expression":
                        cand = _first_text(ch, _TS_IDENT_TYPES)
                    if cand:
                        tname = cand
            if vname and tname and vname not in KEYWORDS and vname not in {"self", "this"}:
                clean_t = tname.rsplit("::", 1)[-1].rsplit(".", 1)[-1]
                if re.fullmatch(r"[A-Za-z_]\w*", clean_t):
                    target_dict = scoped_map.setdefault(next_span, {}) if next_span is not None else file_var_types
                    target_dict.setdefault(vname, clean_t)
        if node.children:
            for ch in reversed(node.children):
                stack.append((ch, next_span))
    scoped_list = [(s, e, vt) for (s, e), vt in sorted(scoped_map.items()) if vt]
    return buf.decode("utf-8", errors="surrogateescape"), file_var_types, scoped_list


_RUST_NOISE_RE = re.compile(
    r"""//[^\n]*|/\*.*?\*/|b?r(#*)".*?"\1|b?"(?:\\.|[^"\\])*"|b?'(?:\\[^\n]{1,8}?|[^'\\\n])'""",
    re.DOTALL,
)

BRACE_SUFFIXES = frozenset({".c", ".cc", ".cpp", ".cxx", ".js", ".jsx", ".ts", ".tsx", ".go", ".java", ".php", ".rs"})
_BARE_CONDITIONS = frozenset({".go", ".rs"})  # `if x {` without parentheses
KEYWORDS = frozenset(
    "async await if for while switch return sizeof catch function func fn else do new typeof assert defined match "
    "print printf fprintf len str int isinstance range super require import export log Error String Number".split()
)
_CALL_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\(")
_IDENT_RE = re.compile(r"\b[A-Za-z_$][\w$]*\b")
_ASSIGNED_RE = re.compile(r"\s*(?:export\s+)?(?:const|let|var)\s+([\w$]+)\b[^=]*=")
_DECLARED_RE = re.compile(
    r"^\s*(?:(?:export|default|async|const|unsafe|pub(?:\([^()]*\))?)\s+)*(?:function\s*\*?|fn)\s*([A-Za-z_$][\w$]*)\s*[<(]", re.MULTILINE
)
_NOISE_RE = re.compile(r"""//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`""", re.DOTALL)
_HEAD_RE = re.compile(r"\)\s*(?:=>|const|noexcept|:\s*[\w<>\[\]. |]+|->[^;]*|(?:throws\s+)?[\w*.()\[\], ]*)?\s*$")
_NAMED_RE = re.compile(
    r"^\s*(?:return\s+)?(?:(?:public|private|protected|static|async|override|export|default|get|set)\s+)*"
    r"(?:(?:function|fn)\s*\*?\s*)?(?!(?:if|for|while|switch|catch|function|func|fn)\b)[A-Za-z_$][\w$]*\s*\((?:[^(){}]|\{[^{}]*\})*\)\s*(?:(?::|->)[^{}=]*)?$"
)
_HANDLER_RE = re.compile(r"\.\w+\(\s*,[^{}]*(?:=>|\))\s*$")  # app.get(<string>, middleware, (req, res) =>
_TOKEN_RE = re.compile(
    r"[{)]|\b(?:if|else|for|while|switch|select|match|try|catch|return|throw|break|continue|case|default|panic)\b(?!\s*:)|"
    r"\bdefault\b|[A-Za-z_$][\w$]*(?=\s*\()"
)
_TYPE_RE = re.compile(
    r"\b(?:class|struct|interface|trait|object)\s+([A-Za-z_]\w*)[^;{}()]*\{"
    r"|\bimpl\b(?:\s*<[^{}]*?>)?(?:\s+[\w:<>, ]+?\s+for)?\s+(?:\w+::)*([A-Za-z_]\w*)[^;{}]*\{"
)
_IMPLEMENTS_RE = re.compile(
    r"\bclass\s+([A-Za-z_]\w*)\b[^;{}()]*\b(?:implements|extends)\s+([A-Za-z_][\w,\s<>]*)\{"
    r"|\bimpl\b(?:\s*<[^{}]*?>)?\s+(?:\w+::)*([A-Za-z_]\w*)(?:<[^{}]*>)?\s+for\s+(?:\w+::)*([A-Za-z_]\w*)"
)
_MIDDLEWARE_USE_RE = re.compile(
    r"""\b(?:router|app|server|mux)\.(?:use|all)\(\s*['"]([^'"]+)['"]\s*,\s*([A-Za-z_$][\w$]*)(?:\s*,\s*([A-Za-z_$][\w$]*))?"""
)
_ROUTE_MOUNT_PATH_RE = re.compile(
    r"""\b(?:router|app|server|mux)\.(?:get|post|put|patch|delete|all)\(\s*['"]([^'"]+)['"]"""
)
_ROUTE_PARAM_RE = re.compile(r":([A-Za-z_]\w*)|\{([A-Za-z_]\w*)\}")
_ANNOTATION_RE = re.compile(r"@(PreAuthorize|Secured|RolesAllowed|UseGuards|RequirePermissions|LoginRequired)\b")
_OBJ_LIT_RE = re.compile(
    r"(?:\b(?:const|let|var)\s+)?\b([A-Za-z_$][\w$]*)\s*=\s*(?:new\s+[A-Za-z_$][\w$]*\s*\(\s*)?\{([^{};\n]{1,300})\}"
)
_CALL_ASSIGN_RE = re.compile(
    r"(?:\b(?:const|let|var|auto|final)\s+)?(?:\b[A-Za-z_][\w<>*&]*\s+)?\b([A-Za-z_$][\w$]*)\s*(?::[^=;,(){}\n]+)?(?::=|=(?![=>]))\s*(?:await\s+)?(?:new\s+)?([A-Za-z_$][\w$]*(?:\s*(?:\?\.|\.|->)\s*[A-Za-z_$][\w$]*)*)\s*\(([^;\n]*)\)"
)
_RETURN_STMT_RE = re.compile(r"\breturn\s+([^;\n}]+)")
_PARAM_NAME_RE = re.compile(r"([A-Za-z_$][\w$]*)\s*(?:=[^,]*)?$")
_GO_METHOD_RE = re.compile(r"\bfunc\s*\(\s*\w*\s*\*?\s*([A-Za-z_]\w*)[^)]*\)\s*\w+\s*\(")
_CPP_METHOD_RE = re.compile(r"\b([A-Za-z_]\w*)(?:<[^<>]*>)?::~?\w+\s*\(")
_RECEIVER_RE = re.compile(r"([A-Za-z_$][\w$]*)?(?:\([^()]*\)|\[[^\[\]]*\])?\s*[?!]?(?:\.|->|::)\s*$")
_CALLED_ON_RE = re.compile(r"([A-Za-z_$][\w$]*(?:\s*(?:\?\.|\.|->)\s*[A-Za-z_$][\w$]*)*)\s*(?:\?\.|\.|->)\s*[A-Za-z_$][\w$]*\s*$")
_CHECK_HINT_RE = re.compile(r"auth|check|verif|valid|perm|access|require|ensure|assert|enforce|needs|owner|admin|login|role|forbid|must|^_*(?:can|is|has)[A-Z_]", re.IGNORECASE)
_PATH_RE = re.compile(r"(?<![\w$.])[A-Za-z_$][\w$]*(?:\s*(?:\?\.|\.|->)\s*[A-Za-z_$][\w$]*)*(?!\s*[\w$(]|\s*:(?!:))")
_ASSIGN_RE = re.compile(r"(?:\b(?:const|let|var|auto|final)\s+)?(?:\b[A-Za-z_][\w<>*&]*\s+)?\b([A-Za-z_$][\w$]*)\s*(?::[^=;,(){}\n]+)?(?::=|=(?![=>]))\s*([^;\n]+)")
_UNPACK_RE = re.compile(r"\b(?:const|let|var)\s*\{([^{}]*)\}\s*=\s*([^;\n]+)")
_WORDS_NO_OBJECT = KEYWORDS | {"true", "false", "null", "nil", "undefined", "None", "const", "let", "var", "in", "of", "not", "and", "or", "as"}
_ENDS = frozenset({"return", "throw", "break", "continue", "panic"})
_LOOPS = frozenset({"for", "while", "switch", "select", "match"})


@dataclass
class Function:
    name: str
    file: str
    line: int
    calls: list[tuple[str, int, bool]] = field(default_factory=list)  # (callee, line, result ignored)
    before: list[frozenset[str]] = field(default_factory=list)  # for each call: the calls certain to have run
    methods: set[str] = field(default_factory=set)  # callees reached through an object
    markers: set[str] = field(default_factory=set)  # decorators, middleware and injected dependencies
    end: int = 0
    handler: bool = False  # an anonymous route handler: nothing calls it by name
    owner: str = ""  # the class or type it is defined in
    labels: list[str] = field(default_factory=list)  # for each call: "cache.delete", or "delete" for a plain call
    uses: list[frozenset[str]] = field(default_factory=list)  # for each call: the objects it names, as "req.params.id"
    derived: dict[str, set[str]] = field(default_factory=dict)  # local name -> the objects it was made from
    params: tuple[str, ...] = ()  # ordered parameter names of this function
    call_args: list[tuple[str, ...]] = field(default_factory=list)  # positional argument object paths per call
    call_kwargs: list[dict[str, str]] = field(default_factory=list)  # keyword / option-bag arg paths per call
    returns_exprs: frozenset[str] = frozenset()  # object paths returned by this function
    assigned_calls: dict[str, tuple[str, tuple[str, ...]]] = field(default_factory=dict)  # local -> (callee_label, arg_paths)
    assigned_call_kwargs: dict[str, dict[str, str]] = field(default_factory=dict)  # local -> {kw: arg_path}
    var_types: dict[str, str] = field(default_factory=dict)  # AST-extracted variable/param -> concrete type name
    route_path: str = ""  # declared HTTP route path for inline route handlers, if any

    def add(
        self,
        callee: str,
        line: int,
        ignored: bool,
        made: set[str],
        receiver: str = "",
        uses: Iterable[str] = (),
        arg_paths: tuple[str, ...] = (),
        kw_paths: dict[str, str] | None = None,
    ) -> None:
        self.calls.append((callee, line, ignored))
        self.before.append(frozenset(made))
        self.labels.append(f"{receiver}.{callee}" if receiver else callee)
        self.uses.append(frozenset(uses))
        self.call_args.append(arg_paths)
        self.call_kwargs.append(dict(kw_paths or {}))
        made.add(callee)

    def least_guarded(self, wanted: object = None, *, by_label: bool = False) -> dict[str, tuple[frozenset[str], int]]:
        """For each callee the call with the fewest earlier calls, counting only names ``wanted`` accepts."""
        best: dict[str, tuple[frozenset[str], int]] = {}
        for (callee, line, _), before, label in zip(self.calls, self.before, self.labels):
            callee = label if by_label else callee
            prior = before if wanted is None else frozenset(n for n in before if wanted(n))  # type: ignore[operator]
            if callee not in best or len(prior) < len(best[callee][0]):
                best[callee] = (prior, line)
        return best


def _merge(made: set[str], ends: list[set[str]]) -> bool:
    """Keep what every branch that continues has done. True when no branch continues."""
    if ends:
        made |= set.intersection(*ends)
    return not ends


# ---------------------------------------------------------------------------
# Python
# ---------------------------------------------------------------------------


def _py_name(node: ast.AST) -> str:
    node = node.func if isinstance(node, ast.Call) else node
    return node.attr if isinstance(node, ast.Attribute) else getattr(node, "id", "")


def _py_path(node: ast.AST) -> str:
    """``request.args["id"]`` as ``request.args.id``; empty for anything that is not a plain path."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _py_path(node.value)
        return f"{base}.{node.attr}" if base else ""
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
        base = _py_path(node.value)
        return f"{base}.{node.slice.value}" if base else ""
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get" and node.args:
        key = node.args[0]  # request.args.get("id")
        base = _py_path(node.func.value)
        return f"{base}.{key.value}" if base and isinstance(key, ast.Constant) and isinstance(key.value, str) else ""
    return ""


def _py_paths(nodes: Iterable[ast.AST | None]) -> set[str]:
    """Every object named in ``nodes``, each by its longest path."""
    found: set[str] = set()
    stack = [node for node in nodes if node is not None]
    while stack:
        node = stack.pop()
        if path := _py_path(node):
            found.add(path)
        elif isinstance(node, ast.Call):
            stack += [*node.args, *(k.value for k in node.keywords), *([node.func.value] if isinstance(node.func, ast.Attribute) else [])]
        else:
            stack += ast.iter_child_nodes(node)
    return found


class _PythonBody:
    def __init__(self, fn: Function) -> None:
        self.fn = fn

    def expr(self, node: ast.AST | None, made: set[str], *, ignored: ast.AST | None = None) -> None:
        if node is None:
            return
        calls: list[ast.Call] = []
        later: list[ast.AST] = []
        stack = [node]
        while stack:
            item = stack.pop()
            if isinstance(item, ast.Lambda):
                later.append(item.body)
                continue
            if isinstance(item, ast.Call) and _py_name(item):
                calls.append(item)
            stack.extend(ast.iter_child_nodes(item))
        for call in sorted(calls, key=lambda c: (c.end_lineno or 0, c.end_col_offset or 0)):  # arguments run first
            receiver = ""
            if isinstance(call.func, ast.Attribute):
                self.fn.methods.add(_py_name(call))
                receiver = _py_path(call.func.value).rpartition(".")[2] or "?"
            uses = _py_paths([*call.args, *(k.value for k in call.keywords), *([call.func.value] if receiver else [])])
            arg_paths = tuple(_py_path(a) for a in call.args)
            kw_paths: dict[str, str] = {}
            for kw in call.keywords:
                if kw.arg:
                    kp = _py_path(kw.value)
                    if not kp:
                        sub = _py_paths([kw.value])
                        kp = max(sub, key=len) if sub else ""
                    if kp:
                        kw_paths[kw.arg] = kp
            self.fn.add(_py_name(call), call.lineno, call is ignored, made, receiver, uses, arg_paths, kw_paths)
        for body in later:
            self.expr(body, set(made))

    def block(self, body: list[ast.stmt], made: set[str]) -> bool:
        """Record every call. True when the block never falls through."""
        for stmt in body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                for decorator in stmt.decorator_list:
                    self.expr(decorator, set(made))
            elif isinstance(stmt, ast.If):
                self.expr(stmt.test, made)
                if self._arms([stmt.body, stmt.orelse], made):
                    return True
            elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
                self.expr(stmt.test if isinstance(stmt, ast.While) else stmt.iter, made)
                self.block(stmt.body, set(made))
                self.block(stmt.orelse, set(made))
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                for item in stmt.items:
                    self.expr(item.context_expr, made)
                if self.block(stmt.body, made):
                    return True
            elif isinstance(stmt, (ast.Try, getattr(ast, "TryStar", ast.Try))):
                stopped = self._arms([[*stmt.body, *stmt.orelse], *(h.body for h in stmt.handlers)], made)
                if self.block(stmt.finalbody, made) or stopped:
                    return True
            elif isinstance(stmt, ast.Match):
                self.expr(stmt.subject, made)
                last = stmt.cases[-1]
                exhaustive = isinstance(last.pattern, ast.MatchAs) and last.pattern.pattern is None and last.guard is None
                if self._arms([*(c.body for c in stmt.cases), *([] if exhaustive else [[]])], made):
                    return True
            elif isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                self.expr(stmt, made)
                return True
            else:
                if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None:
                    names = [n.id for t in getattr(stmt, "targets", None) or [stmt.target] for n in ast.walk(t) if isinstance(n, ast.Name)]  # type: ignore[union-attr]
                    val_node = stmt.value.value if isinstance(stmt.value, ast.Await) else stmt.value
                    for name in names:
                        self.fn.derived.setdefault(name, set()).update(_py_paths([val_node]) - {name})
                        if isinstance(val_node, ast.Dict):
                            for k_node, v_node in zip(val_node.keys, val_node.values):
                                if isinstance(k_node, ast.Constant) and isinstance(k_node.value, str) and v_node is not None:
                                    vpaths = _py_paths([v_node])
                                    if vpaths:
                                        self.fn.derived.setdefault(f"{name}.{k_node.value}", set()).update(vpaths)
                                        self.fn.derived.setdefault(name, set()).update(vpaths - {name})
                        elif isinstance(val_node, ast.Call):
                            cname = _py_name(val_node)
                            recv = _py_path(val_node.func.value) if isinstance(val_node.func, ast.Attribute) else ""
                            clabel = f"{recv}.{cname}" if recv else cname
                            cargs = tuple(_py_path(a) for a in val_node.args)
                            ckw: dict[str, str] = {}
                            for kw in val_node.keywords:
                                kw_paths = _py_paths([kw.value])
                                if kw.arg and kw_paths:
                                    ckw[kw.arg] = _py_path(kw.value) or max(kw_paths, key=len)
                                    self.fn.derived.setdefault(f"{name}.{kw.arg}", set()).update(kw_paths)
                                    self.fn.derived.setdefault(name, set()).update(kw_paths - {name})
                            if clabel:
                                self.fn.assigned_calls[name] = (clabel, cargs)
                                if ckw:
                                    self.fn.assigned_call_kwargs[name] = ckw
                self.expr(stmt, made, ignored=stmt.value if isinstance(stmt, ast.Expr) else None)
        return False

    def _arms(self, arms: list[list[ast.stmt]], made: set[str]) -> bool:
        ends = []
        for arm in arms:
            own = set(made)
            if not self.block(arm, own):
                ends.append(own)
        return _merge(made, ends)


def _python_functions(rel: str, text: str) -> list[Function]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return []
    found: list[Function] = []
    owners = {id(item): node.name for node in ast.walk(tree) if isinstance(node, ast.ClassDef) for item in node.body}
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        owner = owners.get(id(node), "")
        raw_params = [a.arg for a in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs)]
        if owner and raw_params and raw_params[0] in {"self", "cls"}:
            raw_params = raw_params[1:]
        fn = Function(node.name, rel, node.lineno, end=node.end_lineno or node.lineno, owner=owner, params=tuple(raw_params))
        for arg_node in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
            if arg_node.annotation is not None:
                ann = _py_path(arg_node.annotation)
                if ann:
                    fn.var_types[arg_node.arg] = ann.rsplit(".", 1)[-1]
        for sub in ast.walk(node):
            if isinstance(sub, ast.AnnAssign) and isinstance(sub.target, ast.Name) and sub.annotation is not None:
                ann = _py_path(sub.annotation)
                if ann:
                    fn.var_types.setdefault(sub.target.id, ann.rsplit(".", 1)[-1])
        made: set[str] = set()
        for decorator in node.decorator_list:
            if _py_name(decorator):
                fn.add(_py_name(decorator), node.lineno, False, made)
        injected = [n for d in (*node.args.defaults, *node.args.kw_defaults) if d for n in ast.walk(d)]
        fn.markers = set(made) | {_py_name(n) for n in injected if isinstance(n, (ast.Name, ast.Attribute))}
        _PythonBody(fn).block(node.body, made)
        ret_paths: set[str] = set()
        for sub in ast.walk(node):
            if isinstance(sub, ast.Return) and sub.value is not None:
                ret_paths |= _py_paths([sub.value])
        fn.returns_exprs = frozenset(ret_paths)
        found.append(fn)
    return found


# ---------------------------------------------------------------------------
# Brace languages
# ---------------------------------------------------------------------------


class _BraceFile:
    def __init__(self, rel: str, text: str) -> None:
        self.rel = rel
        self.raw_text = text
        masked, file_var_types, scoped_var_types = _ts_mask_and_types(rel, text)
        self.file_var_types = file_var_types
        self.scoped_var_types = scoped_var_types
        if masked is not None:
            self.text = masked
        else:
            noise = _RUST_NOISE_RE if rel.endswith(".rs") else _NOISE_RE
            self.text = noise.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)
        self.bare = Path(rel).suffix.lower() in _BARE_CONDITIONS
        self.newlines = [m.start() for m in re.finditer("\n", self.text)]
        self.pairs: dict[int, int] = {}
        stacks: dict[str, list[int]] = {"(": [], "{": []}
        for match in re.finditer(r"[(){}]", self.text):
            char = match[0]
            if char in stacks:
                stacks[char].append(match.start())
            elif opened := stacks["(" if char == ")" else "{"]:
                self.pairs[opened.pop()] = match.start()
        self.found: list[Function] = []
        self.spans: dict[int, list[int]] = defaultdict(list)  # id(function) -> the bracket of each call
        self.types = [(m.end() - 1, self.pairs.get(m.end() - 1, 0), m[1] or m[2]) for m in _TYPE_RE.finditer(self.text)]

    def line(self, pos: int) -> int:
        return bisect.bisect_left(self.newlines, pos) + 1

    def _head(self, brace: int) -> tuple[int, str]:
        pdepth = 0
        start = 0
        for idx in range(brace - 1, -1, -1):
            ch = self.text[idx]
            if ch == ")":
                pdepth += 1
            elif ch == "(":
                pdepth = max(0, pdepth - 1)
            elif pdepth == 0 and ch in ";{}":
                start = idx + 1
                break
        return start, self.text[start:brace]

    def _is_named(self, start: int, head: str) -> bool:
        """`function f(x)` or a method `f(x)`, but not the callback in `describe(name, function ()`."""
        return bool(_NAMED_RE.match(head)) and self.pairs.get(start + head.find("(")) == start + head.rfind(")")

    def _defines(self, prefix: str, opened: int) -> bool:
        """True for the name in a definition, which is no call."""
        if re.search(r"\b(?:function|func|fn)\s*\*?$", prefix):
            return True
        brace = self._skip(self.pairs.get(opened, opened) + 1)
        return self.text[brace] == "{" and self._is_named(*self._head(brace))

    def functions(self) -> list[Function]:
        pos = 0
        while (brace := self.text.find("{", pos)) != -1:
            start, head = self._head(brace)
            pos = brace + 1  # class, struct, namespace or initializer: look inside
            if _HEAD_RE.search(head):
                pos = self._function(start, head, brace, set()) + 1
        return self.found

    def _function(self, start: int, head: str, brace: int, outer: set[str]) -> int:
        """Read one function. ``outer`` are the calls its enclosing function made before defining it."""
        end = self.pairs.get(brace, len(self.text))
        names = [n for n in _CALL_RE.findall(head) if n not in KEYWORDS]
        line = self.line(start + len(head) - len(head.lstrip()))
        assigned = _ASSIGNED_RE.match(head) if "=>" in head else None  # const save = async (req) => {
        declared = _DECLARED_RE.findall(head)  # code without semicolons puts the lines before it into the head too
        name = assigned.group(1) if assigned else declared[-1] if declared else names[0] if names else "<anonymous>"
        method = _GO_METHOD_RE.search(head) or (_CPP_METHOD_RE.search(head) if self.rel.endswith((".cc", ".cpp", ".cxx")) else None)
        around = [(opened, owner) for opened, closed, owner in self.types if opened < brace < closed]
        owner = method[1] if method else max(around)[1] if around and not outer else ""
        params = self._parse_params(head)
        raw_head = self.raw_text[start:brace]
        rmatch = _ROUTE_MOUNT_PATH_RE.search(raw_head)
        route_path = rmatch.group(1) if rmatch else ""
        end_line = self.line(end)
        fn_var_types = dict(self.file_var_types)
        # Apply enclosing/matching AST function-scoped variable types (widest-to-innermost) without leaking sibling scopes.
        matching_scopes = [
            (e - s, vt)
            for s, e, vt in self.scoped_var_types
            if s <= line + 1 and e >= end_line - 1
        ]
        for _, vt in sorted(matching_scopes, key=lambda item: -item[0]):
            fn_var_types.update(vt)
        fn = Function(
            name,
            self.rel,
            line,
            end=end_line,
            handler=not assigned and bool(_HANDLER_RE.search(head)),
            owner=owner,
            params=params,
            var_types=fn_var_types,
            route_path=route_path,
        )
        made: set[str] = set()
        if "=>" in head or re.search(r"\bfunction\b", head):  # router.post(path, requireAuth, (req, res) => {
            for marker in _IDENT_RE.findall(head[head.find("(") + 1 : head.rfind("(")]):
                if marker not in KEYWORDS:
                    self._add(fn, marker, line, False, made, "", -1)
        for ann in _ANNOTATION_RE.findall(self.text[max(0, start - 200) : start + len(head)]):
            made.add(ann)
        fn.markers = made | outer
        self.found.append(fn)
        self._block(brace + 1, end, fn, made)
        body_text = self.text[brace:end]
        self._derive(fn, body_text)
        ret_paths: set[str] = set()
        for m in _RETURN_STMT_RE.finditer(body_text):
            ret_paths |= self._paths(m[1])
        fn.returns_exprs = frozenset(ret_paths)
        spans = self.spans.pop(id(fn), [])
        fn.uses = [self._used(at) for at in spans]
        fn.call_args = [self._arg_paths(at) for at in spans]
        fn.call_kwargs = [self._arg_kwargs(at) for at in spans]
        return end

    def _parse_params(self, head: str) -> tuple[str, ...]:
        """Extract ordered parameter names (including destructured option-bag fields) from a function signature."""
        end = head.rfind(")")
        if end < 0:
            return ()
        depth, start = 0, -1
        for i in range(end, -1, -1):
            if head[i] == ")":
                depth += 1
            elif head[i] == "(":
                depth -= 1
                if depth == 0:
                    start = i
                    break
        if start < 0:
            return ()
        raw = head[start + 1 : end].strip()
        if not raw or raw == "void":
            return ()
        out: list[str] = []
        buf, nested = [], 0
        for ch in raw + ",":
            if ch in "(<[{}]>":
                nested += 1 if ch in "(<[{" else -1
            if ch == "," and nested == 0:
                part = "".join(buf).strip()
                buf.clear()
                if not part:
                    continue
                # Destructured JS/TS option-bag parameter: `{ docId, workspaceId: wsId }: DeleteInput`
                if part.startswith("{") and "}" in part:
                    inner = part[1 : part.index("}")]
                    for item in inner.split(","):
                        item = item.split("=", 1)[0].strip()
                        if not item:
                            continue
                        key, _, alias = (piece.strip() for piece in item.partition(":"))
                        tok = alias or key
                        if re.fullmatch(r"[\w$]+", tok) and tok not in {"self", "this"}:
                            out.append(tok)
                    continue
                part = part.split("=", 1)[0].strip()
                # Strip TypeScript/Rust/Python/Kotlin `: Type` annotation
                if ":" in part and not part.startswith("{"):
                    part = part.split(":", 1)[0].strip()
                part = re.sub(r"^\s*(?:mut|final|const|ref|readonly|\.\.\.)\s+", "", part)
                if re.fullmatch(r"[\w$]+", part):
                    if part not in {"self", "this"}:
                        out.append(part)
                else:
                    # Go/C/Java `Type name` or `name Type`
                    tokens = re.findall(r"[A-Za-z_$][\w$]*", part)
                    if self.rel.endswith(".go") and tokens:
                        out.append(tokens[0])
                    elif tokens:
                        out.append(tokens[-1])
            else:
                buf.append(ch)
        return tuple(out)

    def _parse_bag_fields(self, raw_bag: str) -> dict[str, str]:
        """Parse ``{ docId: req.params.id, workspaceId }`` into ``{key: value_path}``."""
        out: dict[str, str] = {}
        buf, depth = [], 0
        for ch in raw_bag + ",":
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth = max(0, depth - 1)
            if ch == "," and depth == 0:
                piece = "".join(buf).strip()
                buf.clear()
                if not piece:
                    continue
                if ":" in piece and not piece.startswith("..."):
                    fkey, _, fval = piece.partition(":")
                    fkey = fkey.strip().strip("\"'")
                    paths = self._paths(fval)
                    if re.fullmatch(r"[\w$]+", fkey) and paths:
                        out[fkey] = max(paths, key=len)
                elif re.fullmatch(r"[\w$]+", piece) and piece not in _WORDS_NO_OBJECT:
                    out[piece] = piece
            else:
                buf.append(ch)
        return out

    def _arg_kwargs(self, opened: int) -> dict[str, str]:
        """Keyword / destructured option-bag argument mappings for the call starting at ``opened``."""
        if opened < 0:
            return {}
        close = self.pairs.get(opened, opened)
        raw = self.text[opened + 1 : close]
        if "{" not in raw and ":" not in raw:
            return {}
        out: dict[str, str] = {}
        buf, depth = [], 0
        for ch in raw + ",":
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth = max(0, depth - 1)
            if ch == "," and depth == 0:
                piece = "".join(buf).strip()
                buf.clear()
                if piece.startswith("{") and piece.endswith("}"):
                    out.update(self._parse_bag_fields(piece[1:-1]))
                elif ":" in piece and not piece.startswith(("?", "(")):
                    fkey, _, fval = piece.partition(":")
                    fkey = fkey.strip()
                    if re.fullmatch(r"[\w$]+", fkey):
                        paths = self._paths(fval)
                        if paths:
                            out[fkey] = max(paths, key=len)
            else:
                buf.append(ch)
        return out

    def _arg_paths(self, opened: int) -> tuple[str, ...]:
        """Positional argument object paths of the call starting at ``opened``."""
        if opened < 0:
            return ()
        close = self.pairs.get(opened, opened)
        raw = self.text[opened + 1 : close]
        if not raw.strip():
            return ()
        args: list[str] = []
        buf, depth = [], 0
        for ch in raw + ",":
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth = max(0, depth - 1)
            if ch == "," and depth == 0:
                piece = "".join(buf).strip()
                buf.clear()
                paths = self._paths(piece)
                args.append(max(paths, key=len) if paths else "")
            else:
                buf.append(ch)
        return tuple(args)

    def _add(self, fn: Function, name: str, line: int, ignored: bool, made: set[str], receiver: str, opened: int) -> None:
        self.spans[id(fn)].append(opened)
        fn.add(name, line, ignored, made, receiver)

    def _paths(self, text: str) -> set[str]:
        """Every object named in ``text`` by its longest path. Calls, keys and literals are not objects."""
        found = (re.sub(r"\s|\?", "", m[0]).replace("->", ".") for m in _PATH_RE.finditer(text))
        return {path for path in found if path.split(".")[0] not in _WORDS_NO_OBJECT}

    def _used(self, opened: int) -> frozenset[str]:
        """The objects a call names: the one it is made on, and those in its arguments. ``opened`` is its bracket."""
        if opened < 0:
            return frozenset()
        uses = self._paths(self.text[opened + 1 : self.pairs.get(opened, opened)])
        if whole := _CALLED_ON_RE.search(self.text[max(0, opened - 200) : opened]):
            uses |= self._paths(whole[1])
        return frozenset(uses)

    def _derive(self, fn: Function, body: str) -> None:
        for name, value in _ASSIGN_RE.findall(body):
            made_from = self._paths(value) | {m[1] for m in re.finditer(r"([A-Za-z_$][\w$]*)\s*\.\s*[\w$]+\s*\(", value)}
            fn.derived.setdefault(name, set()).update(made_from - {name})
        for names, value in _UNPACK_RE.findall(body):  # const { id, team: other } = req.params
            source = next(iter(self._paths(value)), "")
            for part in filter(None, (item.strip() for item in names.split(","))):
                key, _, local = (piece.strip() for piece in part.split("=")[0].partition(":"))
                if source and re.fullmatch(r"[\w$]+", local or key):
                    fn.derived.setdefault(local or key, set()).add(f"{source}.{key}")
        for obj_name, fields_raw in _OBJ_LIT_RE.findall(body):  # const cmd = { docId: req.params.docId }
            for field_part in filter(None, (item.strip() for item in fields_raw.split(","))):
                if ":" in field_part:
                    fkey, _, fval = field_part.partition(":")
                    fkey = fkey.strip().strip("\"'")
                    fpaths = self._paths(fval)
                else:
                    fkey = field_part.strip()
                    fpaths = {fkey} if re.fullmatch(r"[\w$]+", fkey) else set()
                if fkey and fpaths:
                    fn.derived.setdefault(f"{obj_name}.{fkey}", set()).update(fpaths - {f"{obj_name}.{fkey}"})
                    fn.derived.setdefault(obj_name, set()).update(fpaths - {obj_name})
        for lhs, clabel_raw, args_raw in _CALL_ASSIGN_RE.findall(body):
            clabel = re.sub(r"\s|\?", "", clabel_raw).replace("->", ".")
            parts: list[str] = []
            kw_map: dict[str, str] = {}
            buf: list[str] = []
            depth = 0
            for ch in args_raw + ",":
                if ch in "([{":
                    depth += 1
                elif ch in ")]}":
                    depth = max(0, depth - 1)
                if ch == "," and depth == 0:
                    piece = "".join(buf).strip()
                    buf.clear()
                    if piece.startswith("{") and piece.endswith("}"):
                        kw_map.update(self._parse_bag_fields(piece[1:-1]))
                    cpaths = self._paths(piece)
                    parts.append(max(cpaths, key=len) if cpaths else "")
                else:
                    buf.append(ch)
            if clabel:
                fn.assigned_calls[lhs] = (clabel, tuple(parts))
                if kw_map:
                    fn.assigned_call_kwargs[lhs] = kw_map

    def _skip(self, pos: int) -> int:
        while pos < len(self.text) - 1 and self.text[pos].isspace():
            pos += 1
        return pos

    def _header(self, pos: int, end: int, fn: Function, made: set[str]) -> int:
        """Record the calls of a condition and return where its body starts."""
        pos = self._skip(pos)
        if self.bare:
            stop = pos
            while stop < end and self.text[stop] != "{":
                stop = self.pairs.get(stop, stop) + 1
            self._block(pos, min(stop, end), fn, made)
            return stop
        if self._word(pos) == "await":  # for await (const x of y) {
            pos = self._skip(self.text.index("await", pos) + 5)
        if self.text[pos : pos + 1] != "(":
            return pos
        close = min(self.pairs.get(pos, end), end)
        self._block(pos + 1, close, fn, made)
        return close + 1

    def _arm(self, pos: int, end: int, fn: Function, made: set[str], base: set[str] | None = None) -> tuple[int, bool]:
        """Read one branch, a block or a single statement. Returns where it ends and whether it stops there."""
        pos = self._skip(pos)
        if self.text[pos : pos + 1] == "{":
            close = min(self.pairs.get(pos, end), end)
            return close + 1, self._block(pos + 1, close, fn, made, base)
        stop = pos
        while stop < end and self.text[stop] not in ";}":
            if self.text[stop] == "\n" and not re.match(r"\s*[.?:&|+]", self.text[stop : stop + 80]):
                break
            stop = self.pairs.get(stop, stop) + 1
        return stop + (self.text[stop : stop + 1] == ";"), self._block(pos, min(stop, end), fn, made)

    def _word(self, pos: int) -> str:
        match = re.compile(r"\s*([a-z]+)\b").match(self.text, pos)
        return match[1] if match else ""

    def _block(self, pos: int, end: int, fn: Function, made: set[str], base: set[str] | None = None) -> bool:
        """Record every call between ``pos`` and ``end``. True when control never reaches ``end``."""
        stopped = False
        pending: list[tuple[int, str, int, bool, str, int]] = []  # calls whose arguments are being read
        while match := _TOKEN_RE.search(self.text, pos, end):
            token, at = match[0], match.start()
            pos = match.end()
            if token == ")":
                while pending and pending[-1][0] <= at:
                    _, name, line, ignored, receiver, opened = pending.pop()
                    self._add(fn, name, line, ignored, made, receiver, opened)
            elif token == "{":
                close = min(self.pairs.get(at, end), end)
                start, head = self._head(at)
                seen = made | {call[1] for call in pending}
                if head.rstrip().endswith(("=>", "|")) or _HEAD_RE.search(head):
                    if _ASSIGNED_RE.match(head) or _HANDLER_RE.search(head) or self._is_named(start, head):
                        self._function(start, head, at, seen)
                    else:
                        self._block(at + 1, close, fn, set(seen))  # a callback: it may never run
                else:
                    stopped |= self._block(at + 1, close, fn, made)
                pos = close + 1
            elif token == "if":
                arms: list[tuple[set[str], bool]] = []
                last = False
                while not last:
                    pos = self._header(pos, end, fn, made)
                    own = set(made)
                    pos, stops = self._arm(pos, end, fn, own)
                    arms.append((own, stops))
                    if self._word(pos) != "else":
                        arms.append((set(made), False))
                        break
                    pos = self.text.index("else", pos) + 4
                    last = self._word(pos) != "if"
                    if last:
                        own = set(made)
                        pos, stops = self._arm(pos, end, fn, own)
                        arms.append((own, stops))
                    else:
                        pos = self.text.index("if", pos) + 2
                stopped |= _merge(made, [own for own, stops in arms if not stops])
            elif token in _LOOPS and (token not in ("match", "select") or self.bare):
                pos = self._header(pos, end, fn, made)
                own = set(made)
                pos, _ = self._arm(pos, end, fn, own, set(made))
            elif token == "try":
                if self.text[self._skip(pos) : self._skip(pos) + 1] == "(":  # try (Reader r = open(x)) {
                    pos = self._header(pos, end, fn, made)
                own = set(made)
                pos, stops = self._arm(pos, end, fn, own)
                ends = [] if stops else [own]
                while self._word(pos) == "catch":
                    pos = self._skip(self.text.index("catch", pos) + 5)
                    if self.text[pos : pos + 1] == "(":
                        pos = self.pairs.get(pos, pos) + 1
                    own = set(made)
                    pos, stops = self._arm(pos, end, fn, own)
                    if not stops:
                        ends.append(own)
                stopped |= _merge(made, ends)
            elif token == "else":  # let Some(x) = y else { return };
                pos, _ = self._arm(pos, end, fn, set(made))
            elif token in ("case", "default") and base is not None:
                made.clear()
                made |= base
            elif token in _ENDS:
                stopped = True
            elif token not in KEYWORDS and self.text[opened := self._skip(pos)] == "(":
                prefix = self.text[max(0, at - 200) : at].rstrip()
                if self._defines(prefix, opened):
                    pos = opened + 1
                    continue
                receiver = ""
                if prefix.endswith((".", "->", "::")):
                    if not prefix.endswith("::"):
                        fn.methods.add(token)
                    called_on = _RECEIVER_RE.search(prefix)
                    receiver = (called_on[1] if called_on else "") or "?"
                close = self.pairs.get(opened, opened)
                ignored = prefix[-1:] in (";", "{", "}")
                if opened < close < end:
                    pending.append((close, token, self.line(at), ignored, receiver, opened))
                else:
                    self._add(fn, token, self.line(at), ignored, made, receiver, opened)
                pos = opened + 1
        for _, name, line, ignored, receiver, opened in reversed(pending):
            self._add(fn, name, line, ignored, made, receiver, opened)
        return stopped


def source_functions(rel: str, text: str) -> list[Function]:
    suffix = Path(rel).suffix.lower()
    if suffix == ".py":
        return _python_functions(rel, text)
    return _BraceFile(rel, text).functions() if suffix in BRACE_SUFFIXES else []


# ---------------------------------------------------------------------------
# Call graph
# ---------------------------------------------------------------------------

_IMPORT_RE = re.compile(r"\b(?:import|require|from|use|include)\b")


_SELF = frozenset({"this", "self", "cls", "super", "Self"})
_NO_SELF_CALLS = frozenset({".py", ".js", ".jsx", ".ts", ".tsx", ".go", ".rs", ".php"})  # a method needs its object here
_NAME_PARTS_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")


def _parts(name: str) -> set[str]:
    """The words of a name without a plural: ``userServices`` is user and service."""
    words = (word.lower() for word in _NAME_PARTS_RE.findall(name))
    return {word[:-1] if len(word) > 3 and word.endswith("s") else word for word in words}


_ROLE_WORDS = frozenset("service repo repository store manager client handler controller provider model dao impl base abstract default my the".split())


class CallGraph:
    """Which function calls which.

    A name with several definitions is matched by the object it is called on, by file, then by import.
    ``cache.delete()`` is no call of the only ``delete`` in the source when that one belongs to
    ``UserService``: a common method name needs a sign that the object fits.
    """

    def __init__(self, files: Iterable[tuple[str, str, list[Function]]]) -> None:
        self.functions: list[Function] = []
        self.imports: dict[str, list[str]] = {}
        self.texts: dict[str, str] = {}
        self.defined: dict[str, list[Function]] = defaultdict(list)
        self.ambiguous: Counter[str] = Counter()
        self._fitting: dict[tuple[str, int, str, str], bool] = {}
        self.var_types: dict[str, dict[str, str]] = defaultdict(dict)  # file -> unambiguous file-wide var_types
        self.points_to: dict[str, set[str]] = defaultdict(set)  # receiver/pointer symbol -> concrete types/callees
        self.cpg_slices: list[dict[str, Any]] = []  # external/prepass dataflow slices
        self.impls: dict[str, set[str]] = defaultdict(set)  # interface/trait/base -> concrete types
        self.middleware_checks: dict[str, list[tuple[str, tuple[str, ...], str]]] = defaultdict(list)  # file -> [(check, route_params, prefix)]
        pending_mounts: list[tuple[str, str, str, tuple[str, ...], str]] = []  # (from_file, router_ident, check, params, prefix)
        all_rels: list[str] = []
        for rel, text, functions in files:
            all_rels.append(rel)
            self.functions += functions
            # Only record a variable type at file level if functions in this file don't disagree on its type.
            seen_types: dict[str, set[str]] = defaultdict(set)
            for fn in functions:
                for vn, vt in fn.var_types.items():
                    seen_types[vn].add(vt)
            for vn, vts in seen_types.items():
                if len(vts) == 1:
                    self.var_types[rel][vn] = next(iter(vts))
            self.texts[rel] = text
            self.imports[rel] = [line for line in text.splitlines() if _IMPORT_RE.search(line)][:400]
            for m in _MIDDLEWARE_USE_RE.finditer(text):
                prefix = m[1]
                route_params = tuple(p1 or p2 for p1, p2 in _ROUTE_PARAM_RE.findall(prefix))
                if not route_params:
                    continue
                mounted = m[3] or ""
                if mounted:
                    pending_mounts.append((rel, mounted, m[2], route_params, prefix))
                else:
                    self.middleware_checks[rel].append((m[2], route_params, prefix))
            for m in _IMPLEMENTS_RE.finditer(text):
                if m[1] and m[2]:
                    for base in re.findall(r"[A-Za-z_]\w*", re.sub(r"<[^<>]*>", "", m[2])):
                        if base not in {"extends", "implements"}:
                            self.impls[base].add(m[1])
                elif m[3] and m[4]:
                    self.impls[m[3]].add(m[4])
        # Propagate cross-file router mounts: app.use('/ws/:workspaceId', requireWorkspaceAccess, docsRouter)
        for from_file, router_ident, check_name, route_params, prefix in pending_mounts:
            matched_files: list[str] = []
            for imp in self.imports.get(from_file, []):
                if re.search(rf"\b{re.escape(router_ident)}\b", imp):
                    if pm := re.search(r"""['"]\.?\.?/([^'"]+)['"]""", imp):
                        stem = Path(pm.group(1)).stem.lower()
                        matched_files.extend(r for r in all_rels if Path(r).stem.lower() == stem)
            if not matched_files:
                ident_parts = _parts(router_ident) - {"router", "routes", "controller", "handler"}
                if ident_parts:
                    matched_files = [r for r in all_rels if r != from_file and ident_parts & _parts(Path(r).stem)]
            for target_rel in dict.fromkeys(matched_files or [from_file]):
                self.middleware_checks[target_rel].append((check_name, route_params, prefix))
        for fn in self.functions:
            if not fn.handler:
                self.defined[fn.name].append(fn)
        self.callers: dict[int, list[tuple[Function, str]]] = defaultdict(list)  # id(callee) -> (caller, label used)
        self.callees: dict[int, dict[str, Function | None]] = {}  # id(caller) -> label -> callee
        self.extra_callees: dict[int, list[Function]] = defaultdict(list)  # indirect / interface / callback edges
        self.callback_edges: dict[int, dict[int, list[Function]]] = defaultdict(lambda: defaultdict(list))  # id(caller) -> call_idx -> [cb]
        self.injected_callees: dict[int, list[Function]] = defaultdict(list)  # external CPG/SVF/CodeQL edges
        for fn in self.functions:
            targets: dict[str, Function | None] = {}
            for label in dict.fromkeys(fn.labels):
                receiver, _, name = label.rpartition(".")
                targets[label] = self.resolve(fn.file, name, receiver, fn.owner, caller=fn)
                # Interface / trait dispatch: record concrete impls in extra_callees whenever the receiver is
                # typed as an interface or unresolved dynamically.
                recv_type = fn.var_types.get(receiver) or self.var_types.get(fn.file, {}).get(receiver, "")
                if receiver and receiver != "?" and (targets[label] is None or recv_type in self.impls):
                    for impl_target in self._resolve_interface(fn.file, name, receiver, caller=fn):
                        if impl_target is not fn and impl_target not in self.extra_callees[id(fn)]:
                            self.extra_callees[id(fn)].append(impl_target)
                            self.callers[id(impl_target)].append((fn, label))
            # Higher-order wrapper / callback arguments: e.g., withAuth(deleteDoc), bus.on('del', handleDelete)
            for call_idx, args in enumerate(fn.call_args):
                for arg in args:
                    if arg and "." not in arg and arg in self.defined:
                        cb = self.resolve(fn.file, arg, "", fn.owner)
                        if cb is not None and cb is not fn:
                            if cb not in self.callback_edges[id(fn)][call_idx]:
                                self.callback_edges[id(fn)][call_idx].append(cb)
                            if cb not in targets.values() and cb not in self.extra_callees[id(fn)]:
                                self.extra_callees[id(fn)].append(cb)
                                self.callers[id(cb)].append((fn, f"cb:{arg}"))
            self.callees[id(fn)] = targets
            for label, target in targets.items():
                if target is not None and target is not fn:
                    self.callers[id(target)].append((fn, label))

    def inject_edges(self, edges: Iterable[tuple[str, str]]) -> int:
        """Merge external CPG/SVF/PhASAR/CodeQL ``(caller_name, callee_name)`` edges into the call graph."""
        added = 0
        for caller_name, callee_name in edges:
            callers = self.defined.get(caller_name, [])
            callees = self.defined.get(callee_name, [])
            for caller in callers:
                for callee in callees:
                    if caller is not callee:
                        if callee not in self.injected_callees[id(caller)]:
                            self.injected_callees[id(caller)].append(callee)
                        if callee not in self.extra_callees[id(caller)]:
                            self.extra_callees[id(caller)].append(callee)
                            self.callers[id(callee)].append((caller, f"cpg:{callee_name}"))
                            added += 1
        return added

    def inject_cpg(self, payload: dict[str, Any]) -> int:
        """Absorb rich CPG/SVF/CodeQL evidence: edges, points-to sets, and parameter/field dataflow slices."""
        edges: list[tuple[str, str]] = []
        for pair in payload.get("edges") or ():
            if isinstance(pair, (list, tuple)) and len(pair) == 2 and pair[0] and pair[1]:
                edges.append((str(pair[0]), str(pair[1])))
            elif isinstance(pair, dict) and pair.get("caller") and pair.get("callee"):
                edges.append((str(pair["caller"]), str(pair["callee"])))
        if payload.get("caller") and payload.get("callee"):
            edges.append((str(payload["caller"]), str(payload["callee"])))

        # Points-to sets: {"repo": ["PostgresDocRepo"], ...}
        pts = payload.get("pointsTo") or payload.get("points_to") or {}
        if isinstance(pts, dict):
            for sym, targets in pts.items():
                if not sym:
                    continue
                vals = [targets] if isinstance(targets, str) else list(targets or ())
                for tgt in vals:
                    if isinstance(tgt, str) and tgt:
                        self.points_to[str(sym)].add(tgt)
            # Clear fit cache so newly injected points-to sets take effect immediately.
            self._fitting.clear()

        # Dataflow / taint slices: [{"caller": ..., "callee": ..., "sourceParam": ..., "targetParam": ..., "field": ...}]
        for key in ("dataflowSlices", "taintPaths", "slices"):
            for item in payload.get(key) or ():
                if not isinstance(item, dict):
                    continue
                caller = str(item.get("caller") or item.get("source") or "")
                callee = str(item.get("callee") or item.get("sink") or "")
                if caller and callee:
                    edges.append((caller, callee))
                    self.cpg_slices.append(
                        {
                            "caller": caller,
                            "callee": callee,
                            "sourceParam": str(item.get("sourceParam") or item.get("param") or ""),
                            "targetParam": str(item.get("targetParam") or item.get("toParam") or ""),
                            "field": str(item.get("field") or ""),
                        }
                    )
        added = self.inject_edges(edges)
        # Re-link interface/points-to callees for receivers whose types just arrived from CPG pointsTo.
        if pts:
            for fn in self.functions:
                for label in dict.fromkeys(fn.labels):
                    receiver, _, name = label.rpartition(".")
                    if not receiver or receiver == "?":
                        continue
                    for impl_target in self._resolve_interface(fn.file, name, receiver, caller=fn):
                        if impl_target is not fn and impl_target not in self.extra_callees[id(fn)]:
                            self.extra_callees[id(fn)].append(impl_target)
                            self.callers[id(impl_target)].append((fn, f"pts:{label}"))
                            added += 1
        return added

    def _resolve_interface(self, file: str, name: str, receiver: str, *, caller: Function | None = None) -> list[Function]:
        """Resolve method calls made on an interface/trait receiver via function-scoped AST types, CPG points-to, or interface impls."""
        candidates = self.defined.get(name, [])
        if not candidates:
            return []
        concrete: set[str] = set()
        # 1. Exact CPG points-to sets take precedence
        for pt in self.points_to.get(receiver, ()):
            concrete.add(pt)
            concrete |= self.impls.get(pt, set())
        # 2. Function-scoped Tree-sitter AST type annotations (falls back to unambiguous file-level type)
        ast_type = (caller.var_types.get(receiver, "") if caller is not None else "") or self.var_types.get(file, {}).get(receiver, "")
        if ast_type:
            concrete.add(ast_type)
            concrete |= self.impls.get(ast_type, set())
        # 3. Declared interface/trait implementations in file text (only if caller didn't bind receiver to a concrete non-interface type)
        if self.impls and (not ast_type or ast_type in self.impls):
            text = self.texts.get(file, "")
            matched_ifaces: set[str] = set()
            named = re.escape(receiver)
            for iface in self.impls:
                if iface in text and re.search(rf"\b{named}\b\s*:\s*(?:&?(?:dyn|impl)\s+)?{re.escape(iface)}\b|\b{re.escape(iface)}\b[\s*&]+{named}\b", text):
                    matched_ifaces.add(iface)
                elif (_parts(iface) - _ROLE_WORDS) and (_parts(iface) - _ROLE_WORDS) & _parts(receiver):
                    matched_ifaces.add(iface)
            concrete |= {c for iface in matched_ifaces for c in self.impls.get(iface, ())}
        return [fn for fn in candidates if fn.owner in concrete][:6]

    def _fits(self, file: str, receiver: str, fn: Function, *, caller: Function | None = None) -> bool:
        key = (file, id(caller) if caller is not None else 0, receiver, fn.owner or fn.file)
        if key not in self._fitting:
            self._fitting[key] = self._may_be(file, receiver, fn, caller=caller)
        return self._fitting[key]

    def _may_be(self, file: str, receiver: str, fn: Function, *, caller: Function | None = None) -> bool:
        """Whether an object called ``receiver`` inside ``caller`` may be what ``fn`` is a method of, or a module that has it."""
        if not fn.owner:
            lines = [line for line in self.imports.get(file, []) if re.search(rf"\b{re.escape(receiver)}\b", line)]
            module = _module(fn.file)
            return receiver in (module, Path(fn.file).parent.name) or any(re.search(rf"\b{re.escape(module)}\b", line) for line in lines)
        # Prefer exact CPG points-to sets and function-scoped Tree-sitter AST type annotations over English word stems!
        if receiver in self.points_to:
            pts = self.points_to[receiver]
            if fn.owner in pts or any(fn.owner in self.impls.get(p, ()) for p in pts):
                return True
        ast_type = (caller.var_types.get(receiver, "") if caller is not None else "") or self.var_types.get(file, {}).get(receiver, "")
        if ast_type:
            if ast_type == fn.owner or fn.owner in self.impls.get(ast_type, ()):
                return True
            if ast_type in self.impls or any(other.owner == ast_type for other in self.functions):
                return False
        owner = _parts(fn.owner)
        if (owner - _ROLE_WORDS or owner) & _parts(receiver):
            return True
        if fn.owner not in self.texts.get(file, ""):
            return False
        named, kind = re.escape(receiver), re.escape(fn.owner)  # store := NewStore(), Store store, store: Store
        return bool(re.search(rf"\b{named}\b\s*(?::=|[:=])[^\n;]*{kind}\b|\b{kind}\b(?:<[^<>\n]*>)?[\s*&]+{named}\b", self.texts.get(file, "")))

    def resolve(
        self, file: str, name: str, receiver: str | None = None, owner: str = "", *, caller: Function | None = None
    ) -> Function | None:
        """The function that ``name`` means inside ``file``, or None when that is not certain.

        ``receiver`` is the object it is called on, empty for a plain call and None when it is unknown.
        """
        found = self.defined.get(name, [])
        if not found:
            return None
        if receiver == "" and Path(file).suffix.lower() in _NO_SELF_CALLS:
            found = [fn for fn in found if not fn.owner]
        elif receiver in _SELF and owner:
            found = [fn for fn in found if fn.owner == owner and fn.file == file] or [fn for fn in found if fn.owner]
        elif receiver:
            fitting = [fn for fn in found if self._fits(file, receiver, fn, caller=caller)]
            common = len(_NAME_PARTS_RE.findall(name)) < 2
            if fitting or common or len(found) > 1:
                found = fitting
        if len(found) == 1:
            return found[0]
        if not found:
            self.ambiguous[name] += 1
            return None
        local = [fn for fn in found if fn.file == file]
        if len(local) == 1:
            return local[0]
        if not local:
            lines = [line for line in self.imports.get(file, []) if re.search(rf"\b{re.escape(name)}\b", line)]
            named = [fn for fn in found if any(re.search(rf"\b{re.escape(_module(fn.file))}\b", line) for line in lines)]
            if len(named) == 1:
                return named[0]
        self.ambiguous[name] += 1
        return None

    def reaching(self, target: Function, *, depth: int = 12) -> set[int]:
        """Identities of ``target`` and of every function with a call path to it."""
        seen, level = {id(target)}, [target]
        for _ in range(depth):
            level = [caller for fn in level for caller, _ in self.callers.get(id(fn), []) if id(caller) not in seen]
            seen |= {id(fn) for fn in level}
        return seen

    def reachable(self, start: Iterable[Function], *, depth: int = 12) -> dict[int, Function]:
        """``start`` and every function it calls, directly or not, by identity."""
        level = {id(fn): fn for fn in start}
        seen = dict(level)
        for _ in range(depth):
            nxt: dict[int, Function] = {}
            for fn in level.values():
                for c in (*self.callees.get(id(fn), {}).values(), *self.extra_callees.get(id(fn), ())):
                    if c is not None and id(c) not in seen:
                        nxt[id(c)] = c
            level = nxt
            seen |= level
        return seen


def _module(rel: str) -> str:
    path = Path(rel)
    return path.parent.name if path.stem in ("index", "__init__", "mod") else path.stem
