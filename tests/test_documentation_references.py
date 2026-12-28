"""Docs, profiles and templates may only name scripts, guides, commands and options that exist."""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.cli import build_parser

# Files of the target or the campaign, not of this repository.
_FOREIGN = {
    "AUTHORIZATION.md", "PROGRAM_RULES.md", "PROGRAM_GUIDELINES.md", "PROGRAM_SCOPE.md", "report.md",
    "gm.py", "generate.py", "a.py", "fixture.mjs", "asan.md", "mac_arm64.md", "mac_build_instructions.md",
}  # fmt: skip
_COMMAND = re.compile(r"scripts/krineon((?:\s+--(?:compact|campaign\s+\S+))*)\s+([a-z][a-z-]+)((?:[^\n`\\]|\\\n|\\.)*)")


def documents() -> list[Path]:
    listed = subprocess.run(
        ["git", "ls-files", "-co", "--exclude-standard"], cwd=PROJECT, capture_output=True, text=True, check=True
    ).stdout.splitlines()
    skip = ("tests/", "krineon/", "scripts/")
    return [PROJECT / f for f in listed if f.endswith((".md", ".json", ".yaml", ".toml")) and not f.startswith(skip)]


class DocumentationReferenceTests(unittest.TestCase):
    def test_named_scripts_and_guides_exist(self) -> None:
        known = {p.name for p in PROJECT.rglob("*") if p.suffix in {".py", ".mjs", ".md"} and ".venv" not in p.parts}
        missing = []
        for path in documents():
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                names = {m[1] for m in re.finditer(r"([\w.-]+\.(?:py|mjs|md))\b", line)}
                missing += [f"{path.relative_to(PROJECT)}:{number} {n}" for n in sorted(names - known - _FOREIGN)]
        self.assertEqual(missing, [])

    def test_links_resolve(self) -> None:
        broken = []
        for path in documents():
            if path.suffix == ".md":
                for link in re.findall(r"\]\(([^)#\s]+)[^)]*\)", path.read_text(encoding="utf-8")):
                    if "://" not in link and not link.startswith("mailto:") and not (path.parent / link).exists():
                        broken.append(f"{path.relative_to(PROJECT)}: {link}")
        self.assertEqual(broken, [])

    def test_named_commands_and_options_exist(self) -> None:
        def _choices(parser: argparse.ArgumentParser) -> dict[str, argparse.ArgumentParser]:
            found = [a.choices for a in parser._actions if isinstance(a, argparse._SubParsersAction)]
            return dict(found[0]) if found else {}

        commands = _choices(build_parser())
        wrong, seen = [], 0
        for path in documents():
            for match in _COMMAND.finditer(path.read_text(encoding="utf-8")):
                seen += 1
                parser = commands.get(match[2])
                if parser is None:
                    wrong.append(f"{path.relative_to(PROJECT)}: krineon {match[2]}")
                elif match[2] != "tool":
                    options = {o for p in (parser, *_choices(parser).values()) for o in p._option_string_actions}
                    used = set(re.findall(r"(?<![\w-])(--[a-z][a-z0-9-]+)", match[3].split("#")[0]))
                    wrong += [f"{path.relative_to(PROJECT)}: krineon {match[2]} {o}" for o in sorted(used - options)]
        self.assertGreater(seen, 50)
        self.assertEqual(wrong, [])


if __name__ == "__main__":
    unittest.main()
