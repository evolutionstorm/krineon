"""Phase 3 neutral architecture exit-gate verification tests."""

from __future__ import annotations

import ast
import sqlite3
import sys
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.store import initialize, list_logical_tables


class Phase3ArchitectureExitGateTests(unittest.TestCase):
    def test_single_sqlite_db_has_at_most_six_logical_tables(self) -> None:
        conn = sqlite3.connect(":memory:")
        try:
            initialize(conn)
            tables = list_logical_tables(conn)
            self.assertLessEqual(len(tables), 6, tables)
        finally:
            conn.close()

    def test_zero_drop_view_hacks_and_zero_intra_repo_sys_executable_hops(self) -> None:
        drop_views: list[str] = []
        intra_repo_hops: list[str] = []
        for base in ("krineon", "scripts"):
            for py_file in sorted((PROJECT / base).rglob("*.py")):
                text = py_file.read_text(encoding="utf-8", errors="ignore")
                if "DROP VIEW" in text:
                    drop_views.append(py_file.relative_to(PROJECT).as_posix())
                tree = ast.parse(text, str(py_file))
                for node in ast.walk(tree):
                    if isinstance(node, ast.List) and node.elts:
                        first = node.elts[0]
                        if (
                            isinstance(first, ast.Attribute)
                            and isinstance(first.value, ast.Name)
                            and first.value.id == "sys"
                            and first.attr == "executable"
                        ):
                            # Allow stdlib `sys.executable -m venv` in tool_installer.py only
                            second = node.elts[1] if len(node.elts) > 1 else None
                            is_stdlib_venv = (
                                isinstance(second, ast.Constant)
                                and second.value == "-m"
                                and len(node.elts) > 2
                                and isinstance(node.elts[2], ast.Constant)
                                and node.elts[2].value == "venv"
                            )
                            if not is_stdlib_venv:
                                intra_repo_hops.append(
                                    f"{py_file.relative_to(PROJECT)}:{node.lineno}"
                                )
        self.assertEqual(drop_views, [], f"DROP VIEW hacks must be eliminated: {drop_views}")
        self.assertEqual(
            intra_repo_hops,
            [],
            f"Intra-repo sys.executable subprocess hops must be zero: {intra_repo_hops}",
        )

    def test_retired_control_planes_deleted_and_total_loc_under_30k(self) -> None:
        retired = (
            "scripts/research_harness.py",
            "scripts/swarm_control.py",
            "scripts/depth_knowledge.py",
            "scripts/campaign_intelligence.py",
            "scripts/krineon_sdk.py",
        )
        still_present = [rel for rel in retired if (PROJECT / rel).exists()]
        self.assertEqual(still_present, [], f"Retired Phase 3 modules remain: {still_present}")

        total_loc = 0
        for base in ("krineon", "scripts"):
            for py_file in (PROJECT / base).rglob("*.py"):
                total_loc += len(py_file.read_text(encoding="utf-8", errors="ignore").splitlines())
        self.assertLessEqual(
            total_loc,
            30_000,
            f"Phase 3 LOC exit gate exceeded (<=30,000 LOC required; got {total_loc})",
        )

    def test_thin_cli_shim_and_reference_doc_budgets(self) -> None:
        shim = PROJECT / "scripts" / "krineon"
        shim_lines = shim.read_text(encoding="utf-8").splitlines()
        self.assertLessEqual(len(shim_lines), 40, f"scripts/krineon shim too large: {len(shim_lines)}L")
        self.assertIn("from krineon.cli import main", "\n".join(shim_lines))

        skill = PROJECT / "SKILL.md"
        self.assertLessEqual(skill.stat().st_size, 4096, f"SKILL.md exceeds 4 KB: {skill.stat().st_size}B")

        self.assertFalse((PROJECT / "references" / "full-methodology.md").exists())
        self.assertFalse((PROJECT / "references" / "web-app-full.md").exists())

        for card_name in ("profile-native.md", "profile-v8.md", "profile-kernel.md", "profile-web.md"):
            card = PROJECT / "references" / card_name
            self.assertTrue(card.is_file(), f"Missing profile card: {card_name}")
            line_count = len(card.read_text(encoding="utf-8").splitlines())
            self.assertLess(line_count, 150, f"Profile card {card_name} exceeds 150L: {line_count}L")

    def test_kernel_store_export_have_zero_scripts_imports(self) -> None:
        violations: list[str] = []
        for subpkg in ("kernel", "store", "export"):
            for py_file in sorted((PROJECT / "krineon" / subpkg).rglob("*.py")):
                tree = ast.parse(py_file.read_text(encoding="utf-8"), str(py_file))
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            if alias.name == "scripts" or alias.name.startswith("scripts."):
                                violations.append(f"{py_file}:{node.lineno}")
                    elif isinstance(node, ast.ImportFrom):
                        mod = node.module or ""
                        if mod == "scripts" or mod.startswith("scripts."):
                            violations.append(f"{py_file}:{node.lineno}")
        self.assertEqual(violations, [], f"Back-imports into scripts/: {violations}")


if __name__ == "__main__":
    unittest.main()
