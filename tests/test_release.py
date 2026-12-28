"""Releases: one branch and one tag per version, which never move."""

from __future__ import annotations

import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon import __version__
from krineon.runtime.release import ReleaseError, git, release


class ReleaseTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.remote, self.work = Path(tmp.name) / "remote", Path(tmp.name) / "work"
        for path in (self.remote, self.work / "krineon"):
            path.mkdir(parents=True)
        git(self.remote, "init", "--bare", "--initial-branch=main")
        git(self.work, "init", "--initial-branch=main")
        for key, value in (("user.name", "t"), ("user.email", "t@example.invalid"), ("commit.gpgsign", "false"), ("tag.gpgsign", "false")):
            git(self.work, "config", key, value)
        git(self.work, "remote", "add", "origin", str(self.remote))

    def commit(self, version: str, other: str = "", push: bool = True) -> str:
        (self.work / "pyproject.toml").write_text(f'[project]\nversion = "{version}"\n', encoding="utf-8")
        (self.work / "krineon" / "__init__.py").write_text(f'__version__ = "{other or version}"\n', encoding="utf-8")
        git(self.work, "add", ".")
        git(self.work, "commit", "--allow-empty", "-m", "x")
        if push:
            git(self.work, "push", "origin", "main")
        return git(self.work, "rev-parse", "HEAD")

    def refs(self) -> set[str]:
        return set(git(self.remote, "for-each-ref", "--format=%(refname)").split())

    def test_a_version_is_released_once(self) -> None:
        first = self.commit("1.1")
        self.assertIn("would create", release(self.work, push=False))
        self.assertEqual(self.refs(), {"refs/heads/main"})
        self.assertIn(first, release(self.work, push=True))
        self.assertEqual(self.refs(), {"refs/heads/main", "refs/heads/release/1.1", "refs/tags/v1.1"})
        self.commit("1.1")
        with self.assertRaisesRegex(ReleaseError, "raise the version"):
            release(self.work, push=True)
        for name in ("release/1.1", "v1.1^{commit}"):
            self.assertEqual(git(self.remote, "rev-parse", name), first)
        self.commit("1.2")
        release(self.work, push=True)
        self.assertIn("refs/heads/release/1.2", self.refs())

    def test_what_is_refused(self) -> None:
        self.commit("1.1")
        self.commit("1.2", push=False)
        with self.assertRaisesRegex(ReleaseError, "push it there first"):
            release(self.work, push=True)
        for version, other in (("1.3", "1.2"), ("1.3; rm", "")):
            self.commit(version, other)
            with self.subTest(version), self.assertRaisesRegex(ReleaseError, "the same version"):
                release(self.work, push=True)
        self.assertEqual(self.refs(), {"refs/heads/main"})

    def test_this_project_names_one_version(self) -> None:
        manifest = tomllib.loads((PROJECT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(manifest["project"]["version"], __version__)


if __name__ == "__main__":
    unittest.main()
