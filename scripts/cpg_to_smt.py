#!/usr/bin/env python3
"""Lift reviewed C/C++ CPG/AST path conditions and statements into bounded SMT queries.

Input is a JSON path witness (or a C/C++ function bound via Clang AST JSON dump).
The witness names variables, their compiler-visible sorts (or C types), optional
sequential C assignment statements (lifted into SSA form), branch conditions, an
optional target condition, and a downstream safety invariant. This tool emits
separate reachability and invariant-break queries so SAT is never mislabeled as
runtime impact.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

try:
    from .z3_boundary_solver import bit_width, bv_literal, custom_smt, normalize_sort, parse_model
except ImportError:
    from z3_boundary_solver import bit_width, bv_literal, custom_smt, normalize_sort, parse_model


class LiftError(ValueError):
    pass


# Standard LP64 C/C++ integer & pointer type table -> (bit_width, signed)
C_TYPE_SPECS: dict[str, tuple[int, bool]] = {
    "bool": (8, False),
    "_bool": (8, False),
    "uint8_t": (8, False),
    "u8": (8, False),
    "__u8": (8, False),
    "uint_fast8_t": (8, False),
    "uint_least8_t": (8, False),
    "unsigned char": (8, False),
    "uchar": (8, False),
    "guchar": (8, False),
    "byte": (8, False),
    "int8_t": (8, True),
    "i8": (8, True),
    "s8": (8, True),
    "__s8": (8, True),
    "char": (8, True),
    "signed char": (8, True),
    "gchar": (8, True),
    "uint16_t": (16, False),
    "u16": (16, False),
    "__u16": (16, False),
    "__be16": (16, False),
    "__le16": (16, False),
    "unsigned short": (16, False),
    "unsigned short int": (16, False),
    "ushort": (16, False),
    "guint16": (16, False),
    "word": (16, False),
    "char16_t": (16, False),
    "int16_t": (16, True),
    "i16": (16, True),
    "s16": (16, True),
    "__s16": (16, True),
    "short": (16, True),
    "short int": (16, True),
    "signed short": (16, True),
    "signed short int": (16, True),
    "gint16": (16, True),
    "uint32_t": (32, False),
    "u32": (32, False),
    "__u32": (32, False),
    "__be32": (32, False),
    "__le32": (32, False),
    "unsigned": (32, False),
    "unsigned int": (32, False),
    "uint": (32, False),
    "guint": (32, False),
    "guint32": (32, False),
    "dword": (32, False),
    "char32_t": (32, False),
    "int32_t": (32, True),
    "i32": (32, True),
    "s32": (32, True),
    "__s32": (32, True),
    "int": (32, True),
    "signed": (32, True),
    "signed int": (32, True),
    "gint": (32, True),
    "gint32": (32, True),
    "wchar_t": (32, True),
    "uint64_t": (64, False),
    "u64": (64, False),
    "__u64": (64, False),
    "__be64": (64, False),
    "__le64": (64, False),
    "size_t": (64, False),
    "uintptr_t": (64, False),
    "unsigned long": (64, False),
    "unsigned long int": (64, False),
    "unsigned long long": (64, False),
    "unsigned long long int": (64, False),
    "ulong": (64, False),
    "guint64": (64, False),
    "gsize": (64, False),
    "usize": (64, False),
    "qword": (64, False),
    "int64_t": (64, True),
    "i64": (64, True),
    "s64": (64, True),
    "__s64": (64, True),
    "ssize_t": (64, True),
    "ptrdiff_t": (64, True),
    "intptr_t": (64, True),
    "off_t": (64, True),
    "off64_t": (64, True),
    "time_t": (64, True),
    "long": (64, True),
    "long int": (64, True),
    "signed long": (64, True),
    "signed long int": (64, True),
    "long long": (64, True),
    "long long int": (64, True),
    "signed long long": (64, True),
    "signed long long int": (64, True),
    "gint64": (64, True),
    "gssize": (64, True),
    "isize": (64, True),
}

C_QUALIFIERS = {"const", "volatile", "restrict", "__restrict", "register", "static", "inline", "struct", "enum", "union", "class"}


def resolve_c_type(raw_type: str, struct_sizes: dict[str, int] | None = None) -> tuple[int, bool] | None:
    cleaned = re.sub(r"\s+", " ", raw_type.strip())
    if not cleaned:
        return None
    if "*" in cleaned:
        return (64, False)
    tokens = [tok for tok in cleaned.split(" ") if tok and tok.lower() not in C_QUALIFIERS]
    if not tokens:
        return None
    normalized = " ".join(tokens).lower()
    if normalized in C_TYPE_SPECS:
        return C_TYPE_SPECS[normalized]
    base_tail = tokens[-1].split("::")[-1]
    if base_tail.lower() in C_TYPE_SPECS:
        return C_TYPE_SPECS[base_tail.lower()]
    if struct_sizes and base_tail in struct_sizes:
        byte_sz = struct_sizes[base_tail]
        if byte_sz in {1, 2, 4, 8}:
            return (byte_sz * 8, False)
    return None


def byte_sizeof(raw_type: str, struct_sizes: dict[str, int] | None = None) -> int | None:
    cleaned = re.sub(r"\s+", " ", raw_type.strip())
    if "*" in cleaned:
        return 8
    tokens = [tok for tok in cleaned.split(" ") if tok and tok.lower() not in C_QUALIFIERS]
    if not tokens:
        return None
    if struct_sizes:
        joined = " ".join(tokens)
        tail = tokens[-1].split("::")[-1]
        if joined in struct_sizes:
            return struct_sizes[joined]
        if tail in struct_sizes:
            return struct_sizes[tail]
    spec = resolve_c_type(cleaned, struct_sizes)
    if spec is not None:
        return max(1, spec[0] // 8)
    return None


@dataclass(frozen=True)
class Token:
    kind: str  # "IDENT", "INT", "STR", "OP", "EOF"
    value: str
    int_value: int = 0
    unsigned_suffix: bool = False
    bits_hint: int | None = None


MULTI_CHAR_OPS = (
    "<<=", ">>=", "->", "::", "<<", ">>", "<=", ">=", "==", "!=", "&&", "||",
    "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "++", "--", "//",
)

SINGLE_CHAR_OPS = set("()[]{}.?,;+-*/%&|^~!<>=:")


def strip_c_comments(source: str) -> str:
    source = re.sub(r"/\*.*?\*/", " ", source, flags=re.S)
    source = re.sub(r"//[^\n]*", " ", source)
    return source


def tokenize_c_expr(source: str) -> list[Token]:
    s = strip_c_comments(source)
    tokens: list[Token] = []
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch.isspace():
            i += 1
            continue
        matched_op = next((op for op in MULTI_CHAR_OPS if s.startswith(op, i)), None)
        if matched_op is not None:
            tokens.append(Token("OP", matched_op))
            i += len(matched_op)
            continue
        if ch in SINGLE_CHAR_OPS:
            tokens.append(Token("OP", ch))
            i += 1
            continue
        if ch == '"':
            j = i + 1
            buf: list[str] = []
            while j < n and s[j] != '"':
                if s[j] == "\\" and j + 1 < n:
                    esc = s[j + 1]
                    buf.append({"n": "\n", "r": "\r", "t": "\t", "0": "\0", '"': '"', "\\": "\\"}.get(esc, esc))
                    j += 2
                else:
                    buf.append(s[j])
                    j += 1
            if j >= n:
                raise LiftError(f"unterminated string literal in {source!r}")
            tokens.append(Token("STR", "".join(buf)))
            i = j + 1
            continue
        if ch == "'":
            j = i + 1
            if j >= n:
                raise LiftError(f"unterminated char literal in {source!r}")
            if s[j] == "\\" and j + 1 < n:
                esc = s[j + 1]
                if esc == "x" and j + 3 < n and all(c in "0123456789abcdefABCDEF" for c in s[j + 2:j + 4]):
                    val = int(s[j + 2:j + 4], 16)
                    j += 4
                else:
                    val = ord({"n": "\n", "r": "\r", "t": "\t", "0": "\0", "'": "'", "\\": "\\"}.get(esc, esc))
                    j += 2
            else:
                val = ord(s[j])
                j += 1
            if j >= n or s[j] != "'":
                raise LiftError(f"invalid char literal in {source!r}")
            tokens.append(Token("INT", str(val), int_value=val, unsigned_suffix=False, bits_hint=8))
            i = j + 1
            continue
        if ch.isdigit():
            m = re.match(
                r"(0[xX][0-9a-fA-F']+|0[bB][01']+|0[0-7']+|[0-9][0-9']*)([uUlLzZ]*)",
                s[i:],
            )
            if not m:
                raise LiftError(f"invalid integer literal near {s[i:i+16]!r}")
            raw_digits = m.group(1).replace("'", "")
            suffix = m.group(2).lower()
            if raw_digits.lower().startswith("0x"):
                val = int(raw_digits, 16)
            elif raw_digits.lower().startswith("0b"):
                val = int(raw_digits, 2)
            elif len(raw_digits) > 1 and raw_digits.startswith("0"):
                val = int(raw_digits, 8)
            else:
                val = int(raw_digits, 10)
            unsigned_flag = "u" in suffix
            bits_hint = 64 if ("ll" in suffix or "z" in suffix) else None
            tokens.append(
                Token("INT", raw_digits, int_value=val, unsigned_suffix=unsigned_flag, bits_hint=bits_hint)
            )
            i += m.end()
            continue
        if ch.isalpha() or ch == "_" or ch == "$":
            m = re.match(r"[A-Za-z_$][A-Za-z0-9_$]*", s[i:])
            assert m is not None
            ident = m.group(0)
            if ident == "and":
                tokens.append(Token("OP", "&&"))
            elif ident == "or":
                tokens.append(Token("OP", "||"))
            elif ident == "not":
                tokens.append(Token("OP", "!"))
            else:
                tokens.append(Token("IDENT", ident))
            i += m.end()
            continue
        raise LiftError(f"unsupported character {ch!r} in path expression {source!r}")
    tokens.append(Token("EOF", ""))
    return tokens


@dataclass(frozen=True)
class EmittedTerm:
    smt: str
    sort: str
    signed: bool = False
    c_type: str = ""


class _CExprParser:
    def __init__(self, tokens: list[Token], lifter: "ExpressionLifter"):
        self.tokens = tokens
        self.pos = 0
        self.lifter = lifter

    def peek(self, offset: int = 0) -> Token:
        idx = min(self.pos + offset, len(self.tokens) - 1)
        return self.tokens[idx]

    def advance(self) -> Token:
        tok = self.peek()
        if self.pos < len(self.tokens) - 1:
            self.pos += 1
        return tok

    def match_op(self, *ops: str) -> str | None:
        tok = self.peek()
        if tok.kind == "OP" and tok.value in ops:
            self.advance()
            return tok.value
        return None

    def expect_op(self, op: str) -> None:
        tok = self.peek()
        if tok.kind != "OP" or tok.value != op:
            raise LiftError(f"expected {op!r}, got {tok.value!r}")
        self.advance()

    def _try_parse_type_in_parens(self) -> tuple[str, int, bool] | None:
        """If tokens starting at self.pos (just after '(') form a C type followed by ')', consume through ')' and return (raw_type, bits, signed)."""
        save = self.pos
        parts: list[str] = []
        depth = 0
        while self.peek().kind != "EOF":
            tok = self.peek()
            if tok.kind == "OP" and tok.value == ")" and depth == 0:
                break
            if tok.kind == "OP" and tok.value == "(":
                depth += 1
            elif tok.kind == "OP" and tok.value == ")":
                depth -= 1
            if tok.kind in {"IDENT"} or (tok.kind == "OP" and tok.value in {"*", "::"}):
                parts.append(tok.value)
                self.advance()
            else:
                self.pos = save
                return None
        if self.peek().kind != "OP" or self.peek().value != ")" or not parts:
            self.pos = save
            return None
        raw_type = " ".join(parts).replace(" :: ", "::")
        # Ensure it's genuinely a C type and not `(x)` where `x` is a declared variable
        if len(parts) == 1 and parts[0] in self.lifter.active_symbols and resolve_c_type(raw_type, self.lifter.struct_sizes) is None:
            self.pos = save
            return None
        spec = resolve_c_type(raw_type, self.lifter.struct_sizes)
        if spec is None:
            # Check struct name for sizeof(Header)
            if raw_type in self.lifter.struct_sizes:
                self.advance()  # consume ')'
                return (raw_type, self.lifter.struct_sizes[raw_type] * 8, False)
            self.pos = save
            return None
        # Also verify that after ')', an expression starter follows (for cast) OR caller handles sizeof(T)
        self.advance()  # consume ')'
        return (raw_type, spec[0], spec[1])

    def parse_full(self) -> EmittedTerm:
        term = self.parse_ternary()
        if self.peek().kind != "EOF":
            raise LiftError(f"unexpected trailing token {self.peek().value!r}")
        return term

    def parse_ternary(self) -> EmittedTerm:
        cond = self.parse_logical_or()
        if self.match_op("?"):
            then_term = self.parse_ternary()
            self.expect_op(":")
            else_term = self.parse_ternary()
            bool_cond = self.lifter._to_bool(cond)
            left, right, target_sort, signed = self.lifter._align_pair(then_term, else_term)
            return EmittedTerm(f"(ite {bool_cond} {left} {right})", target_sort, signed)
        return cond

    def parse_logical_or(self) -> EmittedTerm:
        left = self.parse_logical_and()
        parts = [left]
        while self.match_op("||"):
            parts.append(self.parse_logical_and())
        if len(parts) == 1:
            return left
        bools = [self.lifter._to_bool(p) for p in parts]
        return EmittedTerm(f"(or {' '.join(bools)})", "Bool", False)

    def parse_logical_and(self) -> EmittedTerm:
        left = self.parse_bit_or()
        parts = [left]
        while self.match_op("&&"):
            parts.append(self.parse_bit_or())
        if len(parts) == 1:
            return left
        bools = [self.lifter._to_bool(p) for p in parts]
        return EmittedTerm(f"(and {' '.join(bools)})", "Bool", False)

    def parse_bit_or(self) -> EmittedTerm:
        left = self.parse_bit_xor()
        while self.match_op("|"):
            right = self.parse_bit_xor()
            left = self.lifter._emit_bv_binop("bvor", left, right)
        return left

    def parse_bit_xor(self) -> EmittedTerm:
        left = self.parse_bit_and()
        while self.match_op("^"):
            right = self.parse_bit_and()
            left = self.lifter._emit_bv_binop("bvxor", left, right)
        return left

    def parse_bit_and(self) -> EmittedTerm:
        left = self.parse_equality()
        while self.match_op("&"):
            right = self.parse_equality()
            left = self.lifter._emit_bv_binop("bvand", left, right)
        return left

    def parse_equality(self) -> EmittedTerm:
        left = self.parse_relational()
        while True:
            op = self.match_op("==", "!=")
            if op is None:
                break
            right = self.parse_relational()
            left = self.lifter._emit_compare(op, left, right)
        return left

    def parse_relational(self) -> EmittedTerm:
        left = self.parse_shift()
        while True:
            op = self.match_op("<", "<=", ">", ">=")
            if op is None:
                break
            right = self.parse_shift()
            left = self.lifter._emit_compare(op, left, right)
        return left

    def parse_shift(self) -> EmittedTerm:
        left = self.parse_additive()
        while True:
            op = self.match_op("<<", ">>")
            if op is None:
                break
            right = self.parse_additive()
            left = self.lifter._emit_shift(op, left, right)
        return left

    def parse_additive(self) -> EmittedTerm:
        left = self.parse_multiplicative()
        while True:
            op = self.match_op("+", "-")
            if op is None:
                break
            right = self.parse_multiplicative()
            left = self.lifter._emit_arith(op, left, right)
        return left

    def parse_multiplicative(self) -> EmittedTerm:
        left = self.parse_unary()
        while True:
            op = self.match_op("*", "/", "//", "%")
            if op is None:
                break
            right = self.parse_unary()
            left = self.lifter._emit_arith("/" if op == "//" else op, left, right)
        return left

    def parse_unary(self) -> EmittedTerm:
        # C++ cast: static_cast<T>(expr), reinterpret_cast<T>(expr), const_cast<T>(expr)
        if self.peek().kind == "IDENT" and self.peek().value in {
            "static_cast", "reinterpret_cast", "const_cast", "bit_cast"
        } and self.peek(1).kind == "OP" and self.peek(1).value == "<":
            self.advance()  # cast keyword
            self.advance()  # '<'
            type_parts: list[str] = []
            depth = 1
            while self.peek().kind != "EOF" and depth > 0:
                tok = self.advance()
                if tok.kind == "OP" and tok.value == "<":
                    depth += 1
                    type_parts.append("<")
                elif tok.kind == "OP" and tok.value == ">":
                    depth -= 1
                    if depth > 0:
                        type_parts.append(">")
                elif tok.kind == "OP" and tok.value == ">>" and depth >= 2:
                    depth -= 2
                else:
                    type_parts.append(tok.value)
            raw_type = " ".join(type_parts)
            spec = resolve_c_type(raw_type, self.lifter.struct_sizes)
            if spec is None:
                raise LiftError(f"unsupported C++ cast target type {raw_type!r}")
            self.expect_op("(")
            inner = self.parse_ternary()
            self.expect_op(")")
            return self.lifter._emit_cast(inner, spec[0], spec[1], raw_type)

        # sizeof(T) or sizeof(expr) or sizeof expr
        if self.peek().kind == "IDENT" and self.peek().value == "sizeof":
            self.advance()
            if self.match_op("("):
                save_after_lparen = self.pos
                parsed_type = self._try_parse_type_in_parens()
                if parsed_type is not None:
                    raw_type, bits, _ = parsed_type
                    sz = byte_sizeof(raw_type, self.lifter.struct_sizes) or max(1, bits // 8)
                    return EmittedTerm(str(sz), "Int", False)
                self.pos = save_after_lparen
                inner = self.parse_ternary()
                self.expect_op(")")
                sz = self.lifter._sizeof_term(inner)
                return EmittedTerm(str(sz), "Int", False)
            inner = self.parse_unary()
            sz = self.lifter._sizeof_term(inner)
            return EmittedTerm(str(sz), "Int", False)

        # C-style cast `(type)expr` vs parenthesized `(expr)`
        if self.peek().kind == "OP" and self.peek().value == "(":
            save_lparen = self.pos
            self.advance()  # '('
            parsed_type = self._try_parse_type_in_parens()
            next_tok = self.peek()
            can_start_expr = next_tok.kind in {"IDENT", "INT", "STR"} or (
                next_tok.kind == "OP" and next_tok.value in {"(", "+", "-", "!", "~", "*", "&"}
            )
            if parsed_type is not None and can_start_expr:
                raw_type, bits, signed = parsed_type
                operand = self.parse_unary()
                return self.lifter._emit_cast(operand, bits, signed, raw_type)
            self.pos = save_lparen

        op = self.match_op("!", "-", "+", "~", "*", "&")
        if op is not None:
            operand = self.parse_unary()
            if op == "+":
                return operand
            if op == "!":
                return EmittedTerm(f"(not {self.lifter._to_bool(operand)})", "Bool", False)
            if op == "-":
                w = bit_width(operand.sort)
                if w is not None:
                    return EmittedTerm(f"(bvneg {operand.smt})", operand.sort, True)
                if re.fullmatch(r"\d+", operand.smt):
                    return EmittedTerm(f"(- {operand.smt})", "Int", True)
                return EmittedTerm(f"(- {operand.smt})", operand.sort, True)
            if op == "~":
                term = self.lifter._ensure_bv(operand, default_bits=32)
                return EmittedTerm(f"(bvnot {term.smt})", term.sort, term.signed)
            if op == "*":
                return self.lifter._emit_deref(operand)
            if op == "&":
                return self.lifter._emit_addressof(operand)
        return self.parse_postfix()

    def parse_postfix(self) -> EmittedTerm:
        base = self.parse_primary()
        while True:
            if self.match_op("["):
                index = self.parse_ternary()
                self.expect_op("]")
                base = self.lifter._emit_subscript(base, index)
                continue
            member_op = self.match_op("->", ".")
            if member_op is not None:
                field_tok = self.advance()
                if field_tok.kind != "IDENT":
                    raise LiftError(f"expected member identifier after {member_op!r}")
                base = self.lifter._emit_member(base, member_op, field_tok.value)
                continue
            break
        return base

    def parse_primary(self) -> EmittedTerm:
        if self.match_op("("):
            inner = self.parse_ternary()
            self.expect_op(")")
            return inner
        tok = self.peek()
        if tok.kind == "INT":
            self.advance()
            if tok.bits_hint is not None:
                return EmittedTerm(
                    bv_literal(tok.int_value, tok.bits_hint),
                    f"(_ BitVec {tok.bits_hint})",
                    not tok.unsigned_suffix,
                )
            return EmittedTerm(str(tok.int_value), "Int", not tok.unsigned_suffix)
        if tok.kind == "STR":
            self.advance()
            return EmittedTerm(json.dumps(tok.value), "String", False)
        if tok.kind == "IDENT":
            self.advance()
            ident = tok.value
            # Namespace-qualified identifier `ns::name`
            while self.match_op("::"):
                nxt = self.advance()
                if nxt.kind != "IDENT":
                    raise LiftError("expected identifier after '::'")
                ident = f"{ident}::{nxt.value}"
            low = ident.lower()
            if low in {"true"}:
                return EmittedTerm("true", "Bool", False)
            if low in {"false"}:
                return EmittedTerm("false", "Bool", False)
            if ident in {"NULL", "nullptr"}:
                return EmittedTerm("0", "Int", False)
            if ident == "SIZE_MAX" or ident == "UINT64_MAX":
                return EmittedTerm(bv_literal((1 << 64) - 1, 64), "(_ BitVec 64)", False)
            if ident == "UINT32_MAX":
                return EmittedTerm(bv_literal((1 << 32) - 1, 32), "(_ BitVec 32)", False)
            if ident == "INT32_MAX" or ident == "INT_MAX":
                return EmittedTerm(bv_literal((1 << 31) - 1, 32), "(_ BitVec 32)", True)
            if ident == "INT32_MIN" or ident == "INT_MIN":
                return EmittedTerm(bv_literal(1 << 31, 32), "(_ BitVec 32)", True)
            if ident == "UINT16_MAX":
                return EmittedTerm(bv_literal((1 << 16) - 1, 16), "(_ BitVec 16)", False)
            # Function call?
            if self.match_op("("):
                args: list[EmittedTerm] = []
                if not self.match_op(")"):
                    while True:
                        args.append(self.parse_ternary())
                        if self.match_op(","):
                            continue
                        self.expect_op(")")
                        break
                return self.lifter._emit_call(ident, args)
            return self.lifter._resolve_symbol(ident)
        raise LiftError(f"unexpected token {tok.value!r}")


class ExpressionLifter:
    def __init__(
        self,
        variables: list[dict[str, Any]],
        *,
        structs: dict[str, Any] | None = None,
    ):
        self.variable_defs: list[dict[str, Any]] = []
        self.sorts: dict[str, str] = {}
        self.signed: dict[str, bool] = {}
        self.c_types: dict[str, str] = {}
        self.active_symbols: dict[str, str] = {}
        self.ssa_counters: dict[str, int] = {}
        self.extra_assertions: list[str] = []

        self.struct_fields: dict[str, dict[str, tuple[str, bool]]] = {}
        self.struct_sizes: dict[str, int] = {}
        if isinstance(structs, dict):
            for sname, sbody in structs.items():
                if isinstance(sbody, int):
                    self.struct_sizes[sname] = sbody
                elif isinstance(sbody, dict):
                    fields_map: dict[str, tuple[str, bool]] = {}
                    total_bytes = int(sbody.get("byteSize") or 0)
                    raw_fields = sbody.get("fields", sbody)
                    if isinstance(raw_fields, dict):
                        for fname, fspec in raw_fields.items():
                            if fname == "byteSize":
                                continue
                            fsort, fsigned = self._parse_field_spec(fspec)
                            fields_map[str(fname)] = (fsort, fsigned)
                            fw = bit_width(fsort)
                            if fw and not sbody.get("byteSize"):
                                total_bytes += fw // 8
                    self.struct_fields[str(sname)] = fields_map
                    if total_bytes > 0:
                        self.struct_sizes[str(sname)] = total_bytes

        for raw_var in variables:
            self._register_variable(raw_var)

    def _parse_field_spec(self, fspec: Any) -> tuple[str, bool]:
        if isinstance(fspec, str):
            cspec = resolve_c_type(fspec, self.struct_sizes)
            if cspec is not None:
                return f"(_ BitVec {cspec[0]})", cspec[1]
            return normalize_sort(fspec), False
        if isinstance(fspec, dict):
            if "cType" in fspec and "sort" not in fspec:
                cspec = resolve_c_type(str(fspec["cType"]), self.struct_sizes)
                if cspec is not None:
                    return f"(_ BitVec {cspec[0]})", bool(fspec.get("signed", cspec[1]))
            return normalize_sort(fspec.get("sort", "(_ BitVec 32)")), bool(fspec.get("signed", False))
        return "(_ BitVec 32)", False

    def _sanitize_smt_ident(self, raw_name: str) -> str:
        s = raw_name.strip()
        s = s.replace("->", "__arrow__").replace(".", "__dot__").replace("::", "__ns__")
        s = re.sub(r"[^A-Za-z0-9_]", "_", s)
        if not s or s[0].isdigit():
            s = f"v_{s}"
        return s

    def _register_variable(self, variable: dict[str, Any]) -> str:
        raw_name = str(variable["name"]).strip()
        smt_name = self._sanitize_smt_ident(raw_name)
        c_type = str(variable.get("cType") or variable.get("type") or "").strip()
        if "sort" in variable:
            sort = normalize_sort(variable.get("sort", "Int"))
            is_signed = bool(variable.get("signed", False))
            if not is_signed and c_type:
                cspec = resolve_c_type(c_type, self.struct_sizes)
                if cspec is not None:
                    is_signed = cspec[1]
        elif c_type:
            cspec = resolve_c_type(c_type, self.struct_sizes)
            if cspec is not None:
                sort = f"(_ BitVec {cspec[0]})"
                is_signed = bool(variable.get("signed", cspec[1]))
            else:
                sort = "(_ BitVec 64)"
                is_signed = False
        else:
            sort = "Int"
            is_signed = bool(variable.get("signed", False))

        entry = dict(variable)
        entry["name"] = smt_name
        entry["sort"] = sort
        if is_signed:
            entry["signed"] = True
        if smt_name not in self.sorts:
            self.variable_defs.append(entry)
        self.sorts[smt_name] = sort
        self.signed[smt_name] = is_signed
        self.c_types[smt_name] = c_type
        self.active_symbols[raw_name] = smt_name
        self.active_symbols[smt_name] = smt_name
        return smt_name

    def _declare_synthetic(self, raw_name: str, sort: str, signed: bool = False, c_type: str = "") -> str:
        smt_name = self._sanitize_smt_ident(raw_name)
        if smt_name not in self.sorts:
            entry: dict[str, Any] = {"name": smt_name, "sort": sort}
            if signed:
                entry["signed"] = True
            self.variable_defs.append(entry)
            self.sorts[smt_name] = sort
            self.signed[smt_name] = signed
            self.c_types[smt_name] = c_type
            self.active_symbols[raw_name] = smt_name
            self.active_symbols[smt_name] = smt_name
        return smt_name

    def lift(self, expression: str) -> str:
        tokens = tokenize_c_expr(expression)
        parser = _CExprParser(tokens, self)
        term = parser.parse_full()
        return self._to_bool(term) if term.sort == "Bool" else term.smt

    def lift_condition(self, expression: str) -> str:
        tokens = tokenize_c_expr(expression)
        parser = _CExprParser(tokens, self)
        term = parser.parse_full()
        return self._to_bool(term)

    def lift_statement(self, statement: str) -> None:
        stmt = strip_c_comments(statement).strip().rstrip(";").strip()
        if not stmt:
            return
        # Array element store: `buf[idx] = expr`
        arr_assign = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*\[\s*(.+?)\s*\]\s*=\s*(.+)$", stmt)
        if arr_assign and not stmt[arr_assign.end(2):].lstrip().startswith("=="):
            arr_raw, idx_expr, rhs_expr = arr_assign.group(1), arr_assign.group(2), arr_assign.group(3)
            arr_term = self._resolve_symbol(arr_raw)
            if not arr_term.sort.startswith("(Array "):
                raise LiftError(f"indexed assignment target {arr_raw!r} is not an Array")
            m = re.match(r"^\(Array\s+(\(_ BitVec \d+\)|Int|String)\s+(.+)\)$", arr_term.sort)
            if not m:
                raise LiftError(f"unsupported Array sort {arr_term.sort}")
            idx_sort, elem_sort = m.group(1), m.group(2)
            idx_term = _CExprParser(tokenize_c_expr(idx_expr), self).parse_full()
            rhs_term = _CExprParser(tokenize_c_expr(rhs_expr), self).parse_full()
            idx_smt = self._coerce_to_sort(idx_term, idx_sort)
            rhs_smt = self._coerce_to_sort(rhs_term, elem_sort)
            step = self.ssa_counters.get(arr_raw, 0) + 1
            self.ssa_counters[arr_raw] = step
            ssa_name = self._declare_synthetic(f"{arr_raw}__ssa{step}", arr_term.sort, False)
            self.extra_assertions.append(f"(assert (= {ssa_name} (store {arr_term.smt} {idx_smt} {rhs_smt})))")
            self.active_symbols[arr_raw] = ssa_name
            return

        # Compound assignments: `x += y`, `x -= y`, `x *= y`, `x <<= y`, etc.
        comp_assign = re.match(
            r"^([A-Za-z_][A-Za-z0-9_]*(?:(?:\.|->)[A-Za-z_][A-Za-z0-9_]*)*)\s*(\+=|-=|\*=|/=|%=|<<=|>>=|&=|\|=|\^=)\s*(.+)$",
            stmt,
        )
        if comp_assign:
            lhs_raw, op_eq, rhs_raw = comp_assign.group(1), comp_assign.group(2), comp_assign.group(3)
            bin_op = op_eq[:-1]
            stmt = f"{lhs_raw} = ({lhs_raw}) {bin_op} ({rhs_raw})"

        # Typed declaration + init OR plain assignment: `[const] [uint16_t] lhs = rhs`
        # Split on first `=` that is not `==`, `!=`, `<=`, `>=`
        eq_match = re.search(r"(?<![=!<>])=(?!=)", stmt)
        if not eq_match:
            raise LiftError(f"unsupported C statement (expected assignment): {statement!r}")
        lhs_part = stmt[:eq_match.start()].strip()
        rhs_part = stmt[eq_match.end():].strip()
        rhs_term = _CExprParser(tokenize_c_expr(rhs_part), self).parse_full()

        # Check whether lhs_part has a C type prefix (e.g. `uint16_t alloc_sz` or `size_t total`)
        decl_match = re.match(r"^(.+?)\s+([*]?\s*[A-Za-z_][A-Za-z0-9_]*)$", lhs_part)
        target_sort = rhs_term.sort
        target_signed = rhs_term.signed
        target_ctype = rhs_term.c_type
        lhs_name = lhs_part
        if decl_match:
            type_prefix = decl_match.group(1).strip()
            var_part = decl_match.group(2).strip()
            if var_part.startswith("*"):
                type_prefix = f"{type_prefix} *"
                var_part = var_part[1:].strip()
            cspec = resolve_c_type(type_prefix, self.struct_sizes)
            if cspec is not None:
                lhs_name = var_part
                target_sort = f"(_ BitVec {cspec[0]})"
                target_signed = cspec[1]
                target_ctype = type_prefix
            elif type_prefix in {"auto"}:
                lhs_name = var_part
        if lhs_name in self.active_symbols:
            existing_smt = self.active_symbols[lhs_name]
            if not decl_match:
                target_sort = self.sorts[existing_smt]
                target_signed = self.signed.get(existing_smt, False)
                target_ctype = self.c_types.get(existing_smt, "")
        else:
            # Ensure base variable exists so `(get-value (...))` includes it
            self._declare_synthetic(lhs_name, target_sort, target_signed, target_ctype)

        coerced_rhs = self._coerce_to_sort(rhs_term, target_sort)
        step = self.ssa_counters.get(lhs_name, 0) + 1
        self.ssa_counters[lhs_name] = step
        ssa_name = self._declare_synthetic(f"{lhs_name}__ssa{step}", target_sort, target_signed, target_ctype)
        self.extra_assertions.append(f"(assert (= {ssa_name} {coerced_rhs}))")
        self.active_symbols[lhs_name] = ssa_name
        self.active_symbols[self._sanitize_smt_ident(lhs_name)] = ssa_name

    def finalize_ssa_bindings(self) -> list[str]:
        bindings: list[str] = []
        for raw_name, step in self.ssa_counters.items():
            if step <= 0:
                continue
            base_smt = self._sanitize_smt_ident(raw_name)
            final_ssa = self.active_symbols.get(raw_name)
            if base_smt in self.sorts and final_ssa and base_smt != final_ssa:
                bindings.append(f"(assert (= {base_smt} {final_ssa}))")
        return bindings

    def _resolve_symbol(self, ident: str) -> EmittedTerm:
        if ident in self.active_symbols:
            smt_name = self.active_symbols[ident]
            return EmittedTerm(
                smt_name,
                self.sorts[smt_name],
                self.signed.get(smt_name, False),
                self.c_types.get(smt_name, ""),
            )
        sanitized = self._sanitize_smt_ident(ident)
        if sanitized in self.active_symbols:
            smt_name = self.active_symbols[sanitized]
            return EmittedTerm(
                smt_name,
                self.sorts[smt_name],
                self.signed.get(smt_name, False),
                self.c_types.get(smt_name, ""),
            )
        raise LiftError(f"path expression references undeclared variable {ident}")

    def _sizeof_term(self, term: EmittedTerm) -> int:
        if term.c_type:
            sz = byte_sizeof(term.c_type, self.lifter_struct_sizes())
            if sz is not None:
                return sz
        w = bit_width(term.sort)
        if w is not None:
            return max(1, w // 8)
        return 8

    def lifter_struct_sizes(self) -> dict[str, int]:
        return self.struct_sizes

    def _to_bool(self, term: EmittedTerm) -> str:
        if term.sort == "Bool":
            return term.smt
        w = bit_width(term.sort)
        if w is not None:
            return f"(distinct {term.smt} {bv_literal(0, w)})"
        if term.sort == "Int":
            return f"(distinct {term.smt} 0)"
        raise LiftError(f"cannot convert sort {term.sort} to boolean condition")

    def _int_literal_value(self, smt: str) -> int | None:
        if re.fullmatch(r"-?\d+", smt):
            return int(smt)
        m = re.fullmatch(r"\(-\s+(\d+)\)", smt)
        if m:
            return -int(m.group(1))
        return None

    def _coerce_to_sort(self, term: EmittedTerm, target_sort: str) -> str:
        if term.sort == target_sort:
            return term.smt
        target_w = bit_width(target_sort)
        src_w = bit_width(term.sort)
        if target_w is not None:
            if term.sort == "Int":
                lit = self._int_literal_value(term.smt)
                if lit is not None:
                    return bv_literal(lit, target_w)
                return f"((_ int2bv {target_w}) {term.smt})"
            if term.sort == "Bool":
                return f"(ite {term.smt} {bv_literal(1, target_w)} {bv_literal(0, target_w)})"
            if src_w is not None:
                if src_w < target_w:
                    ext = "sign_extend" if term.signed else "zero_extend"
                    return f"((_ {ext} {target_w - src_w}) {term.smt})"
                if src_w > target_w:
                    return f"((_ extract {target_w - 1} 0) {term.smt})"
        if target_sort == "Int" and src_w is not None:
            return f"(bv2nat {term.smt})"
        if target_sort == "Bool":
            return self._to_bool(term)
        raise LiftError(f"cannot coerce {term.sort} to {target_sort}")

    def _ensure_bv(self, term: EmittedTerm, default_bits: int = 32) -> EmittedTerm:
        if bit_width(term.sort) is not None:
            return term
        target_sort = f"(_ BitVec {default_bits})"
        return EmittedTerm(self._coerce_to_sort(term, target_sort), target_sort, term.signed)

    def _integer_promote(self, term: EmittedTerm) -> EmittedTerm:
        """Apply C integer promotion before the usual arithmetic conversions."""

        width = bit_width(term.sort)
        if width is None or width >= 32:
            return term
        target = "(_ BitVec 32)"
        # Every 8- and 16-bit integer value fits in a 32-bit signed int.
        return EmittedTerm(
            self._coerce_to_sort(term, target),
            target,
            True,
            term.c_type,
        )

    def _align_pair(self, left: EmittedTerm, right: EmittedTerm) -> tuple[str, str, str, bool]:
        left = self._integer_promote(left)
        right = self._integer_promote(right)
        lw = bit_width(left.sort)
        rw = bit_width(right.sort)
        if lw is not None and rw is not None:
            target_w = max(lw, rw)
            target_sort = f"(_ BitVec {target_w})"
            # C usual arithmetic conversions: if same width and either is unsigned -> unsigned;
            # if wider type is unsigned -> unsigned; if wider type is signed -> signed.
            if lw == rw:
                result_signed = left.signed and right.signed
            elif lw > rw:
                result_signed = left.signed
            else:
                result_signed = right.signed
            return (
                self._coerce_to_sort(left, target_sort),
                self._coerce_to_sort(right, target_sort),
                target_sort,
                result_signed,
            )
        if lw is not None and right.sort == "Int":
            # Check if integer literal overflows `lw` (e.g. `uint16_t x <= 100000`) -> widen both to 64-bit!
            lit = self._int_literal_value(right.smt)
            if lit is not None:
                min_bound = -(1 << (lw - 1)) if left.signed else 0
                max_bound = ((1 << (lw - 1)) - 1) if left.signed else ((1 << lw) - 1)
                if (lit < min_bound or lit > max_bound) and lw < 64:
                    wider = 32 if lw < 32 and -(1 << 31) <= lit <= (1 << 32) - 1 else 64
                    target_sort = f"(_ BitVec {wider})"
                    return (
                        self._coerce_to_sort(left, target_sort),
                        bv_literal(lit, wider),
                        target_sort,
                        left.signed or lit < 0,
                    )
            return left.smt, self._coerce_to_sort(right, left.sort), left.sort, left.signed
        if rw is not None and left.sort == "Int":
            lit = self._int_literal_value(left.smt)
            if lit is not None:
                min_bound = -(1 << (rw - 1)) if right.signed else 0
                max_bound = ((1 << (rw - 1)) - 1) if right.signed else ((1 << rw) - 1)
                if (lit < min_bound or lit > max_bound) and rw < 64:
                    wider = 32 if rw < 32 and -(1 << 31) <= lit <= (1 << 32) - 1 else 64
                    target_sort = f"(_ BitVec {wider})"
                    return (
                        bv_literal(lit, wider),
                        self._coerce_to_sort(right, target_sort),
                        target_sort,
                        right.signed or lit < 0,
                    )
            return self._coerce_to_sort(left, right.sort), right.smt, right.sort, right.signed
        if left.sort == "Bool" and right.sort == "Bool":
            return left.smt, right.smt, "Bool", False
        if left.sort == "String" and right.sort == "String":
            return left.smt, right.smt, "String", False
        if left.sort == "Int" and right.sort == "Int":
            return left.smt, right.smt, "Int", left.signed or right.signed
        raise LiftError(f"incompatible operand sorts {left.sort} and {right.sort}")

    def _emit_bv_binop(self, op: str, left: EmittedTerm, right: EmittedTerm) -> EmittedTerm:
        if left.sort == "Int" and right.sort == "Int":
            left = self._ensure_bv(left, 64)
        l_smt, r_smt, sort, signed = self._align_pair(left, right)
        return EmittedTerm(f"({op} {l_smt} {r_smt})", sort, signed)

    def _emit_shift(self, op: str, left: EmittedTerm, right: EmittedTerm) -> EmittedTerm:
        left_bv = self._ensure_bv(left, 64)
        lw = bit_width(left_bv.sort)
        assert lw is not None
        r_smt = self._coerce_to_sort(right, left_bv.sort)
        smt_op = "bvshl" if op == "<<" else ("bvashr" if left_bv.signed else "bvlshr")
        return EmittedTerm(f"({smt_op} {left_bv.smt} {r_smt})", left_bv.sort, left_bv.signed)

    def _emit_arith(self, op: str, left: EmittedTerm, right: EmittedTerm) -> EmittedTerm:
        l_smt, r_smt, sort, signed = self._align_pair(left, right)
        is_bv = bit_width(sort) is not None
        if is_bv:
            if op == "+":
                smt_op = "bvadd"
            elif op == "-":
                smt_op = "bvsub"
            elif op == "*":
                smt_op = "bvmul"
            elif op == "/":
                smt_op = "bvsdiv" if signed else "bvudiv"
            elif op == "%":
                smt_op = "bvsrem" if signed else "bvurem"
            else:
                raise LiftError(f"unsupported arithmetic operator {op!r}")
        else:
            smt_op = {"+": "+", "-": "-", "*": "*", "/": "div", "%": "mod"}[op]
        return EmittedTerm(f"({smt_op} {l_smt} {r_smt})", sort, signed)

    def _emit_compare(self, op: str, left: EmittedTerm, right: EmittedTerm) -> EmittedTerm:
        l_smt, r_smt, sort, signed = self._align_pair(left, right)
        if op == "==":
            return EmittedTerm(f"(= {l_smt} {r_smt})", "Bool", False)
        if op == "!=":
            return EmittedTerm(f"(distinct {l_smt} {r_smt})", "Bool", False)
        is_bv = bit_width(sort) is not None
        if is_bv:
            table = {
                "<": "bvslt" if signed else "bvult",
                "<=": "bvsle" if signed else "bvule",
                ">": "bvsgt" if signed else "bvugt",
                ">=": "bvsge" if signed else "bvuge",
            }
            smt_op = table[op]
        else:
            smt_op = op
        return EmittedTerm(f"({smt_op} {l_smt} {r_smt})", "Bool", False)

    def _emit_cast(self, operand: EmittedTerm, bits: int, signed: bool, raw_type: str = "") -> EmittedTerm:
        if bits not in {8, 16, 32, 64}:
            raise LiftError(f"unsupported cast width {bits}")
        target_sort = f"(_ BitVec {bits})"
        src_w = bit_width(operand.sort)
        if src_w is None:
            if operand.sort == "Int":
                lit = self._int_literal_value(operand.smt)
                if lit is not None:
                    return EmittedTerm(bv_literal(lit, bits), target_sort, signed, raw_type)
                return EmittedTerm(f"((_ int2bv {bits}) {operand.smt})", target_sort, signed, raw_type)
            if operand.sort == "Bool":
                return EmittedTerm(
                    f"(ite {operand.smt} {bv_literal(1, bits)} {bv_literal(0, bits)})",
                    target_sort,
                    signed,
                    raw_type,
                )
            raise LiftError(f"cannot cast {operand.sort} to {target_sort}")
        if src_w > bits:
            return EmittedTerm(f"((_ extract {bits - 1} 0) {operand.smt})", target_sort, signed, raw_type)
        if src_w < bits:
            # In C, integer widening sign-extends iff the SOURCE type is signed (unless explicit scast pattern)
            use_sign_ext = operand.signed
            ext = "sign_extend" if use_sign_ext else "zero_extend"
            return EmittedTerm(f"((_ {ext} {bits - src_w}) {operand.smt})", target_sort, signed, raw_type)
        return EmittedTerm(operand.smt, target_sort, signed, raw_type)

    def _emit_member(self, base: EmittedTerm, op: str, field: str) -> EmittedTerm:
        raw_chain = f"{base.smt}{op}{field}"
        if raw_chain in self.active_symbols:
            return self._resolve_symbol(raw_chain)
        sanitized = self._sanitize_smt_ident(raw_chain)
        if sanitized in self.active_symbols:
            return self._resolve_symbol(sanitized)
        # Check struct layout metadata if base has a known C struct/pointer type
        base_struct = re.sub(r"[*\s]", "", re.sub(r"\b(const|struct|class|volatile)\b", "", base.c_type)).strip()
        field_sort = "(_ BitVec 32)"
        field_signed = False
        if base_struct in self.struct_fields and field in self.struct_fields[base_struct]:
            field_sort, field_signed = self.struct_fields[base_struct][field]
        elif any(tok in field.lower() for tok in ("size", "cap", "offset", "ptr", "addr", "count64")):
            field_sort = "(_ BitVec 64)"
        # If base pointer is non-null checked on path, member access stays cleanly bound to synthetic field symbol
        sym = self._declare_synthetic(raw_chain, field_sort, field_signed)
        return EmittedTerm(sym, field_sort, field_signed)

    def _emit_deref(self, ptr: EmittedTerm) -> EmittedTerm:
        # Determine pointee width from pointer C type (default 32-bit int or 8-bit for char*/uint8_t*)
        pointee_bits = 32
        pointee_signed = False
        if ptr.c_type and "*" in ptr.c_type:
            pointee_raw = ptr.c_type.rsplit("*", 1)[0].strip()
            cspec = resolve_c_type(pointee_raw, self.struct_sizes)
            if cspec is not None:
                pointee_bits, pointee_signed = cspec
        mem_name = f"__mem{pointee_bits}"
        mem_sort = f"(Array (_ BitVec 64) (_ BitVec {pointee_bits}))"
        self._declare_synthetic(mem_name, mem_sort, False)
        addr_smt = self._coerce_to_sort(ptr, "(_ BitVec 64)")
        return EmittedTerm(f"(select {mem_name} {addr_smt})", f"(_ BitVec {pointee_bits})", pointee_signed)

    def _emit_addressof(self, operand: EmittedTerm) -> EmittedTerm:
        addr_sym = self._declare_synthetic(f"addr_of_{operand.smt}", "(_ BitVec 64)", False, f"{operand.c_type} *")
        self.extra_assertions.append(f"(assert (distinct {addr_sym} (_ bv0 64)))")
        return EmittedTerm(addr_sym, "(_ BitVec 64)", False, f"{operand.c_type} *")

    def _emit_subscript(self, base: EmittedTerm, index: EmittedTerm) -> EmittedTerm:
        if base.sort.startswith("(Array "):
            m = re.match(r"^\(Array\s+(\(_ BitVec \d+\)|Int|String)\s+(.+)\)$", base.sort)
            if not m:
                raise LiftError(f"malformed Array sort {base.sort}")
            idx_sort, elem_sort = m.group(1), m.group(2)
            idx_smt = self._coerce_to_sort(index, idx_sort)
            return EmittedTerm(f"(select {base.smt} {idx_smt})", elem_sort, False)
        # C pointer indexing `ptr[i]` == `*(ptr + i * sizeof(*ptr))`
        if bit_width(base.sort) == 64:
            elem_bytes = 1
            if base.c_type and "*" in base.c_type:
                pointee_raw = base.c_type.rsplit("*", 1)[0].strip()
                elem_bytes = byte_sizeof(pointee_raw, self.struct_sizes) or 1
            idx_64 = self._coerce_to_sort(index, "(_ BitVec 64)")
            scaled = idx_64 if elem_bytes == 1 else f"(bvmul {idx_64} {bv_literal(elem_bytes, 64)})"
            addr = EmittedTerm(f"(bvadd {base.smt} {scaled})", "(_ BitVec 64)", False, base.c_type)
            return self._emit_deref(addr)
        raise LiftError("subscript requires an Array or 64-bit pointer variable")

    def _emit_call(self, func: str, args: list[EmittedTerm]) -> EmittedTerm:
        cast_match = re.fullmatch(r"(s?cast)(\d+)", func)
        if cast_match and len(args) == 1:
            return self._emit_cast(args[0], int(cast_match.group(2)), cast_match.group(1) == "scast")
        if func in {"len", "strlen"} and len(args) == 1:
            if args[0].sort != "String":
                raise LiftError(f"{func}() lifting requires a String sort variable")
            res = EmittedTerm(f"(str.len {args[0].smt})", "Int", False)
            if func == "strlen":
                return self._emit_cast(res, 64, False, "size_t")
            return res
        if func in {"abs", "labs", "llabs"} and len(args) == 1:
            arg = args[0]
            w = bit_width(arg.sort)
            if w is not None:
                zero = bv_literal(0, w)
                return EmittedTerm(f"(ite (bvslt {arg.smt} {zero}) (bvneg {arg.smt}) {arg.smt})", arg.sort, False)
            return EmittedTerm(f"(abs {arg.smt})", "Int", False)
        if func in {"min", "std::min", "MIN"} and len(args) == 2:
            cond = self._emit_compare("<", args[0], args[1])
            l_smt, r_smt, sort, signed = self._align_pair(args[0], args[1])
            return EmittedTerm(f"(ite {cond.smt} {l_smt} {r_smt})", sort, signed)
        if func in {"max", "std::max", "MAX"} and len(args) == 2:
            cond = self._emit_compare(">", args[0], args[1])
            l_smt, r_smt, sort, signed = self._align_pair(args[0], args[1])
            return EmittedTerm(f"(ite {cond.smt} {l_smt} {r_smt})", sort, signed)
        raise LiftError(f"unsupported function call {func}() in path expression")


def condition_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, dict) and isinstance(value.get("expression"), str):
        return value["expression"]
    if isinstance(value, dict) and isinstance(value.get("code"), str):
        code = value["code"].strip()
        match = re.match(r"(?:if|while|switch)\s*\((.*)\)\s*\{?\s*$", code, re.S)
        return match.group(1) if match else code
    raise LiftError("conditions must be strings or objects with expression")


def extract_witness_from_c_source(
    source_file: Path,
    function_name: str,
    *,
    compile_flags: list[str] | None = None,
) -> dict[str, Any]:
    """Use `clang -Xclang -ast-dump=json` to extract C/C++ parameter/local types and guard conditions."""
    clang_bin = shutil.which("clang++") if source_file.suffix.lower() in {".cc", ".cpp", ".cxx", ".hpp"} else shutil.which("clang")
    if not clang_bin:
        raise LiftError("clang/clang++ is required for --from-c-source AST witness extraction")
    cmd = [
        clang_bin,
        "-Xclang",
        "-ast-dump=json",
        "-fsyntax-only",
        *(compile_flags or []),
        str(source_file),
    ]
    completed = subprocess.run(cmd, text=True, capture_output=True, check=False, timeout=30)
    if completed.returncode != 0 and not completed.stdout.strip():
        raise LiftError(f"clang AST dump failed: {completed.stderr.strip()[:240]}")
    ast_root = json.loads(completed.stdout)
    lines = source_file.read_text(encoding="utf-8", errors="replace").splitlines()

    def find_fn(node: dict[str, Any]) -> dict[str, Any] | None:
        if node.get("kind") in {"FunctionDecl", "CXXMethodDecl"} and node.get("name") == function_name:
            if any(child.get("kind") == "CompoundStmt" for child in node.get("inner", []) if isinstance(child, dict)):
                return node
        for child in node.get("inner", []) if isinstance(node.get("inner"), list) else []:
            if isinstance(child, dict):
                found = find_fn(child)
                if found is not None:
                    return found
        return None

    fn_node = find_fn(ast_root)
    if fn_node is None:
        raise LiftError(f"function {function_name!r} not found in {source_file}")

    variables: list[dict[str, Any]] = []
    seen_vars: set[str] = set()
    guards: list[str] = []
    last_line = [0]

    def _loc_line(loc_obj: dict[str, Any] | None) -> int:
        if not isinstance(loc_obj, dict):
            return last_line[0]
        exp = loc_obj.get("expansionLoc") if isinstance(loc_obj.get("expansionLoc"), dict) else {}
        line_val = loc_obj.get("line") or exp.get("line")
        if isinstance(line_val, int) and line_val > 0:
            last_line[0] = line_val
            return line_val
        return last_line[0]

    def source_slice(range_obj: dict[str, Any] | None, fallback_line: int) -> str:
        if not isinstance(range_obj, dict):
            return ""
        begin = range_obj.get("begin", {})
        end = range_obj.get("end", {})
        b_line = _loc_line(begin) or fallback_line
        b_col = begin.get("col") or (begin.get("expansionLoc") or {}).get("col")
        e_line = _loc_line(end) or b_line
        e_col = end.get("col") or (end.get("expansionLoc") or {}).get("col")
        e_tok_len = end.get("tokLen") or (end.get("expansionLoc") or {}).get("tokLen") or 1
        if not (isinstance(b_line, int) and isinstance(e_line, int) and 1 <= b_line <= len(lines) and b_line == e_line):
            return ""
        row = lines[b_line - 1]
        if isinstance(b_col, int) and isinstance(e_col, int):
            return row[max(0, b_col - 1): e_col - 1 + int(e_tok_len)].strip()
        return ""

    def walk(node: dict[str, Any]) -> None:
        if isinstance(node.get("range"), dict):
            _loc_line(node["range"].get("begin"))
        if isinstance(node.get("loc"), dict):
            _loc_line(node["loc"])
        node_line = last_line[0]
        kind = node.get("kind")
        if kind in {"ParmVarDecl", "VarDecl"}:
            vname = str(node.get("name") or "").strip()
            qual = str((node.get("type") or {}).get("qualType") or "").strip()
            if vname and vname not in seen_vars:
                cspec = resolve_c_type(qual)
                if cspec is not None:
                    seen_vars.add(vname)
                    variables.append({
                        "name": vname,
                        "sort": f"(_ BitVec {cspec[0]})",
                        "signed": cspec[1],
                        "cType": qual,
                    })
        elif kind == "IfStmt":
            inner = [c for c in node.get("inner", []) if isinstance(c, dict)]
            if inner:
                cond_src = source_slice(inner[0].get("range"), node_line)
                if cond_src:
                    guards.append(cond_src)
        for child in node.get("inner", []) if isinstance(node.get("inner"), list) else []:
            if isinstance(child, dict):
                walk(child)

    walk(fn_node)
    return {
        "variables": variables,
        # A flat AST walk cannot tell which mutually-exclusive branch led to
        # the requested sink.  Keep the candidates for review, but do not
        # unsoundly conjoin every condition into one path.
        "branchConditions": [],
        "candidateBranchConditions": guards,
        "sourcePath": [f"{source_file.name}:{function_name}"],
    }


def build_query(spec: dict[str, Any], *, invariant_break: bool) -> str:
    variables = spec.get("variables")
    if (not isinstance(variables, list) or not variables) and isinstance(spec.get("sourceBinding"), dict):
        sb = spec["sourceBinding"]
        extracted = extract_witness_from_c_source(
            Path(str(sb["file"])),
            str(sb["function"]),
            compile_flags=list(sb.get("compileFlags") or []),
        )
        variables = extracted["variables"]
        spec = {**extracted, **spec, "variables": variables}
    if not isinstance(variables, list) or not variables:
        raise LiftError("path witness requires variables")
    lifter = ExpressionLifter(
        variables,
        structs=spec.get("structs") if isinstance(spec.get("structs"), dict) else None,
    )
    statements = spec.get("statements") or []
    if not isinstance(statements, list):
        raise LiftError("statements must be an array of C assignment strings")
    for stmt in statements:
        lifter.lift_statement(str(stmt))

    branch_conditions = spec.get("branchConditions")
    if branch_conditions is None:
        branch_conditions = spec.get("dominatingGuards", [])
    if not isinstance(branch_conditions, list):
        raise LiftError("branchConditions or CPG dominatingGuards must be an array")
    assertions = list(lifter.extra_assertions)
    assertions.extend(
        f"(assert {lifter.lift_condition(condition_text(condition))})"
        for condition in branch_conditions
    )
    if spec.get("targetCondition"):
        assertions.append(f"(assert {lifter.lift_condition(condition_text(spec['targetCondition']))})")
    if invariant_break:
        invariant = spec.get("safetyInvariant")
        if not invariant:
            raise LiftError("invariant-break query requires safetyInvariant")
        assertions.append(f"(assert (not {lifter.lift_condition(condition_text(invariant))}))")
    assertions.extend(lifter.finalize_ssa_bindings())
    query, _ = custom_smt({
        "variables": lifter.variable_defs,
        "assertions": assertions,
    })
    return query


def run_z3(smt: str, executable: str, timeout: int, var_names: list[str] | None = None) -> dict[str, Any]:
    completed = subprocess.run(
        [executable, "-in"], input=smt, text=True, capture_output=True,
        check=False, timeout=timeout,
    )
    if completed.returncode:
        raise LiftError(completed.stderr.strip() or "Z3 failed")
    verdict = completed.stdout.strip().splitlines()[0] if completed.stdout.strip() else "unknown"
    out: dict[str, Any] = {"verdict": verdict, "stdout": completed.stdout}
    if verdict == "sat" and var_names:
        try:
            out["model"] = parse_model(completed.stdout, var_names)
        except Exception:
            pass
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("witness", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--z3", default="z3")
    parser.add_argument("--timeout", type=int, default=30)
    parser.add_argument("--no-solve", action="store_true")
    args = parser.parse_args(argv)
    try:
        spec = json.loads(args.witness.read_text(encoding="utf-8"))
        if not isinstance(spec, dict):
            raise LiftError("path witness must be an object")
        reachability = build_query(spec, invariant_break=False)
        invariant_break = build_query(spec, invariant_break=True)
        declared_names = [
            re.sub(r"[^A-Za-z0-9_]", "_", str(v.get("name", "")).replace("->", "__arrow__").replace(".", "__dot__"))
            for v in (spec.get("variables") or [])
            if isinstance(v, dict) and v.get("name")
        ]
        result: dict[str, Any] = {
            "schemaVersion": 1,
            "producer": "krineon-cpg-to-smt",
            "sourcePath": spec.get("sourcePath") or (
                spec.get("paths", [[]])[0]
                if isinstance(spec.get("paths"), list) and spec.get("paths")
                else []
            ),
            "queries": {
                "reachability": {"smtlib": reachability, "question": "is the target path satisfiable?"},
                "invariantBreak": {"smtlib": invariant_break, "question": "can the path hold while the safety invariant is false?"},
            },
            "verdictBoundary": "SAT yields a testcase candidate, not runtime evidence or a vulnerability verdict",
        }
        if not args.no_solve:
            executable = shutil.which(args.z3)
            if executable is None:
                raise LiftError(f"Z3 executable not found: {args.z3}")
            result["queries"]["reachability"].update(
                run_z3(reachability, executable, args.timeout, declared_names)
            )
            result["queries"]["invariantBreak"].update(
                run_z3(invariant_break, executable, args.timeout, declared_names)
            )
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        return 0
    except (LiftError, RuntimeError, json.JSONDecodeError, OSError, subprocess.TimeoutExpired) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
