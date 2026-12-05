#!/usr/bin/env python3
"""Lift reviewed CPG/AST path conditions into bounded SMT queries.

Input is a JSON path witness, not arbitrary source code. The witness must name
variables, their compiler-visible sorts, branch conditions, an optional target
condition, and a downstream safety invariant. This tool emits separate
reachability and invariant-break queries so SAT is never mislabeled as impact.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

try:
    from .z3_boundary_solver import bit_width, bv_literal, custom_smt, normalize_sort
except ImportError:
    from z3_boundary_solver import bit_width, bv_literal, custom_smt, normalize_sort


class LiftError(ValueError):
    pass


def normalize_expression(value: str) -> str:
    result = value.strip()
    casts = {
        "uint8_t": (8, False), "int8_t": (8, True),
        "uint16_t": (16, False), "int16_t": (16, True),
        "uint32_t": (32, False), "int32_t": (32, True),
        "uint64_t": (64, False), "int64_t": (64, True),
        "u8": (8, False), "u16": (16, False),
        "u32": (32, False), "u64": (64, False),
    }
    for name, (bits, signed) in casts.items():
        result = re.sub(
            rf"\(\s*{re.escape(name)}\s*\)\s*([A-Za-z_][A-Za-z0-9_]*)",
            rf"{'scast' if signed else 'cast'}{bits}(\1)", result,
        )
    result = result.replace("&&", " and ").replace("||", " or ")
    result = re.sub(r"!(?!=)", " not ", result)
    result = re.sub(r"\btrue\b", "True", result, flags=re.I)
    result = re.sub(r"\bfalse\b", "False", result, flags=re.I)
    return result.strip()


class ExpressionLifter:
    def __init__(self, variables: list[dict[str, Any]]):
        self.sorts = {
            str(variable["name"]): normalize_sort(variable.get("sort", "Int"))
            for variable in variables
        }
        self.signed = {
            str(variable["name"]): bool(variable.get("signed"))
            for variable in variables
        }

    def lift(self, expression: str) -> str:
        try:
            node = ast.parse(normalize_expression(expression), mode="eval").body
        except SyntaxError as exc:
            raise LiftError(f"unsupported path expression {expression!r}: {exc.msg}") from exc
        result, _sort = self._emit(node)
        return result

    def _coerce(self, value: str, sort: str, target: str) -> str:
        width = bit_width(target)
        if sort == "Int" and width is not None:
            if re.fullmatch(r"-?\d+", value):
                return bv_literal(int(value), width)
            negative = re.fullmatch(r"\(- (\d+)\)", value)
            if negative:
                return bv_literal(-int(negative.group(1)), width)
        return value

    def _signed(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return self.signed.get(node.id, False)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            return node.func.id.startswith("scast")
        if isinstance(node, ast.UnaryOp):
            return self._signed(node.operand)
        if isinstance(node, ast.BinOp):
            return self._signed(node.left) or self._signed(node.right)
        return False

    def _emit(self, node: ast.AST) -> tuple[str, str]:
        if isinstance(node, ast.Name):
            if node.id not in self.sorts:
                raise LiftError(f"path expression references undeclared variable {node.id}")
            return node.id, self.sorts[node.id]
        if isinstance(node, ast.Constant):
            if isinstance(node.value, bool):
                return ("true" if node.value else "false"), "Bool"
            if isinstance(node.value, int):
                return str(node.value), "Int"
            if isinstance(node.value, str):
                return json.dumps(node.value), "String"
            raise LiftError(f"unsupported constant {node.value!r}")
        if isinstance(node, ast.BoolOp):
            operation = "and" if isinstance(node.op, ast.And) else "or"
            values = [self._emit(value)[0] for value in node.values]
            return f"({operation} {' '.join(values)})", "Bool"
        if isinstance(node, ast.UnaryOp):
            value, sort = self._emit(node.operand)
            if isinstance(node.op, ast.Not):
                return f"(not {value})", "Bool"
            if isinstance(node.op, ast.USub):
                return f"(- {value})", sort
            if isinstance(node.op, ast.Invert):
                return f"(bvnot {value})", sort
            raise LiftError("unsupported unary operator")
        if isinstance(node, ast.BinOp):
            left, left_sort = self._emit(node.left)
            right, right_sort = self._emit(node.right)
            sort = left_sort if left_sort != "Int" else right_sort
            left = self._coerce(left, left_sort, sort)
            right = self._coerce(right, right_sort, sort)
            bitvector = bit_width(sort) is not None
            operations = {
                ast.Add: "bvadd" if bitvector else "+",
                ast.Sub: "bvsub" if bitvector else "-",
                ast.Mult: "bvmul" if bitvector else "*",
                ast.BitAnd: "bvand", ast.BitOr: "bvor", ast.BitXor: "bvxor",
                ast.LShift: "bvshl",
                ast.RShift: "bvashr" if self._signed(node.left) else "bvlshr",
                ast.Mod: "bvurem" if bitvector else "mod",
                ast.FloorDiv: "bvudiv" if bitvector else "div",
            }
            operation = next((value for kind, value in operations.items() if isinstance(node.op, kind)), None)
            if operation is None:
                raise LiftError(f"unsupported binary operator {type(node.op).__name__}")
            return f"({operation} {left} {right})", sort
        if isinstance(node, ast.Compare) and len(node.ops) == len(node.comparators) == 1:
            left, left_sort = self._emit(node.left)
            right, right_sort = self._emit(node.comparators[0])
            sort = left_sort if left_sort != "Int" else right_sort
            left = self._coerce(left, left_sort, sort)
            right = self._coerce(right, right_sort, sort)
            bitvector = bit_width(sort) is not None
            signed = self._signed(node.left) or self._signed(node.comparators[0])
            operations = {
                ast.Eq: "=", ast.NotEq: "distinct",
                ast.Lt: ("bvslt" if signed else "bvult") if bitvector else "<",
                ast.LtE: ("bvsle" if signed else "bvule") if bitvector else "<=",
                ast.Gt: ("bvsgt" if signed else "bvugt") if bitvector else ">",
                ast.GtE: ("bvsge" if signed else "bvuge") if bitvector else ">=",
            }
            operation = next((value for kind, value in operations.items() if isinstance(node.ops[0], kind)), None)
            if operation is None:
                raise LiftError("unsupported comparison")
            return f"({operation} {left} {right})", "Bool"
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            cast_match = re.fullmatch(r"(s?cast)(\d+)", node.func.id)
            if cast_match and len(node.args) == 1:
                bits = int(cast_match.group(2))
                if bits not in {8, 16, 32, 64}:
                    raise LiftError(f"unsupported cast width {bits}")
                value, sort = self._emit(node.args[0])
                source_bits = bit_width(sort)
                if source_bits is None:
                    return f"((_ int2bv {bits}) {value})", f"(_ BitVec {bits})"
                if source_bits > bits:
                    return f"((_ extract {bits - 1} 0) {value})", f"(_ BitVec {bits})"
                if source_bits < bits:
                    extension = "sign_extend" if cast_match.group(1) == "scast" else "zero_extend"
                    return f"((_ {extension} {bits - source_bits}) {value})", f"(_ BitVec {bits})"
                return value, sort
            if node.func.id == "len" and len(node.args) == 1:
                value, sort = self._emit(node.args[0])
                if sort != "String":
                    raise LiftError("len() lifting currently requires String")
                return f"(str.len {value})", "Int"
        if isinstance(node, ast.Subscript):
            value, sort = self._emit(node.value)
            if not sort.startswith("(Array "):
                raise LiftError("subscript requires an Array variable")
            index, _ = self._emit(node.slice)
            parsed = re.match(r"\(Array\s+.+\s+(.+)\)", sort)
            return f"(select {value} {index})", parsed.group(1) if parsed else "Int"
        raise LiftError(f"unsupported AST expression node {type(node).__name__}")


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


def build_query(spec: dict[str, Any], *, invariant_break: bool) -> str:
    variables = spec.get("variables")
    if not isinstance(variables, list) or not variables:
        raise LiftError("path witness requires variables")
    lifter = ExpressionLifter(variables)
    branch_conditions = spec.get("branchConditions")
    if branch_conditions is None:
        branch_conditions = spec.get("dominatingGuards", [])
    if not isinstance(branch_conditions, list):
        raise LiftError("branchConditions or CPG dominatingGuards must be an array")
    assertions = [
        f"(assert {lifter.lift(condition_text(condition))})"
        for condition in branch_conditions
    ]
    if spec.get("targetCondition"):
        assertions.append(f"(assert {lifter.lift(condition_text(spec['targetCondition']))})")
    if invariant_break:
        invariant = spec.get("safetyInvariant")
        if not invariant:
            raise LiftError("invariant-break query requires safetyInvariant")
        assertions.append(f"(assert (not {lifter.lift(condition_text(invariant))}))")
    query, _ = custom_smt({
        "variables": variables,
        "assertions": assertions,
    })
    return query


def run_z3(smt: str, executable: str, timeout: int) -> dict[str, Any]:
    completed = subprocess.run(
        [executable, "-in"], input=smt, text=True, capture_output=True,
        check=False, timeout=timeout,
    )
    if completed.returncode:
        raise LiftError(completed.stderr.strip() or "Z3 failed")
    verdict = completed.stdout.strip().splitlines()[0] if completed.stdout.strip() else "unknown"
    return {"verdict": verdict, "stdout": completed.stdout}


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
            result["queries"]["reachability"].update(run_z3(reachability, executable, args.timeout))
            result["queries"]["invariantBreak"].update(run_z3(invariant_break, executable, args.timeout))
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        return 0
    except (LiftError, json.JSONDecodeError, OSError, subprocess.TimeoutExpired) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
