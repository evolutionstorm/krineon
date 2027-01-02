"""Unit tests for read-only target checkout isolation and first-principles repo search."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.discovery import (
    cleanroom_search,
    isolate_checkout,
    list_cleanroom_files,
    remove_isolated_checkout,
    run_prepass,
    verify_isolated_checkout,
)
from krineon.store import CampaignStore, list_nodes
from scripts.antigravity_hook import evaluate_hook


def _build_fixture_repo(repo: Path, *, init_git: bool = False) -> None:
    (repo / "src").mkdir(parents=True)
    (repo / "docs").mkdir(parents=True)
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / "update-agent").mkdir(parents=True)
    (repo / "orb-jobs-agent").mkdir(parents=True)

    (repo / "src" / "parser.rs").write_text("pub fn parse() { /* SENTINEL_TOKEN */ }\n", encoding="utf-8")
    (repo / "src" / "handler.c").write_text("/* SENTINEL_TOKEN */\nint run(void) { return 0; }\n", encoding="utf-8")
    (repo / "CHANGELOG.md").write_text("# SENTINEL_TOKEN history\n", encoding="utf-8")
    (repo / "update-agent" / "CHANGELOG.md").write_text("# SENTINEL_TOKEN sub-changelog\n", encoding="utf-8")
    (repo / "RELEASES.md").write_text("# SENTINEL_TOKEN releases\n", encoding="utf-8")
    (repo / "README.md").write_text("# SENTINEL_TOKEN readme\n", encoding="utf-8")
    (repo / "deny.toml").write_text('# SENTINEL_TOKEN\nignore = ["RUSTSEC-0000-0000"]\n', encoding="utf-8")
    (repo / "docs" / "mermaid.min.js").write_text(
        "/* SENTINEL_TOKEN */ el.innerHTML = x;\n", encoding="utf-8"
    )
    (repo / "docs" / "guide.md").write_text("SENTINEL_TOKEN doc guide\n", encoding="utf-8")
    (repo / ".github" / "workflows" / "ci.yml").write_text("name: SENTINEL_TOKEN\n", encoding="utf-8")
    (repo / "orb-jobs-agent" / "handlers.md").write_text("SENTINEL_TOKEN handler notes\n", encoding="utf-8")

    if init_git and shutil.which("git"):
        env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.invalid",
        }
        subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True, env=env)
        subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, env=env)
        subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True, env=env)
        # Create a genuine packed-refs entry containing SENTINEL_TOKEN to verify zero .git leakage
        subprocess.run(["git", "-C", str(repo), "branch", "SENTINEL_TOKEN"], check=True, env=env)
        subprocess.run(["git", "-C", str(repo), "pack-refs", "--all"], check=True, env=env)
    else:
        (repo / ".git").mkdir(parents=True)
        (repo / ".git" / "packed-refs").write_text("# SENTINEL_TOKEN refs/heads/secret\n", encoding="utf-8")


class CleanroomIsolationAndSearchTests(unittest.TestCase):
    def test_cleanroom_search_and_file_listing_exclude_contamination_sources(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            _build_fixture_repo(repo, init_git=False)

            res = cleanroom_search(repo, "SENTINEL_TOKEN")
            matched_files = sorted(m["filePath"] for m in res["matches"])
            self.assertEqual(matched_files, ["src/handler.c", "src/parser.rs"], res)
            self.assertGreaterEqual(res["dirsPruned"], 3)
            self.assertGreaterEqual(res["filesExcluded"], 6)

            # Even with include_markdown=True, CHANGELOG/RELEASES/README/docs/.git/deny.toml remain excluded
            res_md = cleanroom_search(repo, "SENTINEL_TOKEN", include_markdown=True)
            matched_md = sorted(m["filePath"] for m in res_md["matches"])
            self.assertEqual(
                matched_md,
                ["orb-jobs-agent/handlers.md", "src/handler.c", "src/parser.rs"],
                res_md,
            )

            # File listing with glob filter
            listed = list_cleanroom_files(repo, globs=["*.rs"])
            self.assertEqual(listed["files"], ["src/parser.rs"], listed)

    @unittest.skipUnless(shutil.which("git"), "git is required for archive/worktree isolation tests")
    def test_isolate_checkout_archive_and_worktree_enforce_readonly_and_detect_tamper(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            _build_fixture_repo(repo, init_git=True)
            campaign = root / "campaign"

            with CampaignStore(campaign) as store:
                # 1. Archive mode: zero .git/, excluded files stripped, 0444/0555 read-only
                iso = isolate_checkout(store, repo, revision="HEAD", mode="archive")
                iso_path = Path(iso["isolatedPath"])
                self.assertTrue(iso["readOnly"])
                self.assertFalse(iso["gitMetadataPresent"])
                self.assertFalse((iso_path / ".git").exists())
                self.assertFalse((iso_path / "CHANGELOG.md").exists())
                self.assertFalse((iso_path / "RELEASES.md").exists())
                self.assertFalse((iso_path / "README.md").exists())
                self.assertFalse((iso_path / "deny.toml").exists())
                self.assertFalse((iso_path / "docs").exists())
                self.assertTrue((iso_path / "src" / "parser.rs").is_file())
                self.assertTrue(iso["dockerMountArg"].endswith(":/workspace:ro"))
                self.assertGreaterEqual(iso["strippedCount"], 6)

                # Verify permissions are read-only
                file_mode = (iso_path / "src" / "parser.rs").stat().st_mode
                dir_mode = iso_path.stat().st_mode
                self.assertEqual(file_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH), 0)
                self.assertEqual(dir_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH), 0)

                # Integrity check passes while untouched
                check_ok = verify_isolated_checkout(iso_path)
                self.assertTrue(check_ok["clean"], check_ok)

                # DAG recorded isolated_checkout node
                nodes = list_nodes(store.conn, kind="isolated_checkout")
                self.assertEqual(len(nodes), 1)

                # Loosening permissions and modifying a file is detected by verify_isolated_checkout
                (iso_path / "src").chmod(0o700)
                (iso_path / "src" / "parser.rs").chmod(0o600)
                (iso_path / "src" / "parser.rs").write_text("// tampered\n", encoding="utf-8")
                check_bad = verify_isolated_checkout(iso_path)
                self.assertFalse(check_bad["clean"], check_bad)
                self.assertIn("src/parser.rs", check_bad["modified"])
                self.assertIn("src/parser.rs", check_bad["writableEntries"])
                remove_isolated_checkout(iso_path)
                self.assertFalse(iso_path.exists())

                # 2. Detached worktree mode is refused by default (CVE-2026-55607 .git worktree collision hardening)
                with self.assertRaisesRegex(ValueError, "worktree is retired"):
                    isolate_checkout(store, repo, revision="HEAD", mode="worktree")
                wt = isolate_checkout(store, repo, revision="HEAD", mode="worktree", allow_unsafe_worktree=True)
                wt_path = Path(wt["isolatedPath"])
                self.assertTrue(wt["readOnly"])
                self.assertTrue(verify_isolated_checkout(wt_path)["clean"])
                remove_isolated_checkout(wt_path)

    def test_prepass_excludes_docs_and_antigravity_hook_blocks_contamination(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            _build_fixture_repo(repo, init_git=False)

            with CampaignStore(root / "campaign") as store:
                summary = run_prepass(store, repo, enable_external_scanners=False)
                self.assertGreaterEqual(summary["skippedExcluded"], 1)
                leads = list_nodes(store.conn, kind="lead")
                lead_files = [n["payload"]["filePath"] for n in leads]
                self.assertNotIn("docs/mermaid.min.js", lead_files)

            # Antigravity first-principles hook blocks .git/packed-refs, CHANGELOG.md, deny.toml
            env = {"KRINEON_FIRST_PRINCIPLES_HOOK": "1"}
            for blocked_cmd in (
                "cat .git/packed-refs",
                "rg foo update-agent/CHANGELOG.md",
                "cat RELEASES.md",
                "cat deny.toml",
            ):
                res = evaluate_hook(
                    {
                        "hookEventName": "PreToolUse",
                        "toolCall": {"name": "run_command", "args": {"CommandLine": blocked_cmd}},
                    },
                    env=env,
                )
                self.assertEqual(res.get("decision"), "deny", blocked_cmd)

            allowed = evaluate_hook(
                {
                    "hookEventName": "PreToolUse",
                    "toolCall": {
                        "name": "run_command",
                        "args": {"CommandLine": "scripts/krineon --compact search --source . --pattern parse"},
                    },
                },
                env=env,
            )
            self.assertEqual(allowed, {})

    @unittest.skipUnless(shutil.which("git"), "git is required for CLI isolation test")
    def test_cli_isolate_checkout_and_search_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            _build_fixture_repo(repo, init_git=True)
            campaign = root / "campaign"

            iso_proc = subprocess.run(
                [
                    sys.executable,
                    str(PROJECT / "scripts" / "krineon"),
                    "--compact",
                    "--campaign",
                    str(campaign),
                    "isolate-checkout",
                    "--source",
                    str(repo),
                    "--revision",
                    "HEAD",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(iso_proc.returncode, 0, f"{iso_proc.stdout}\n{iso_proc.stderr}")
            iso_doc = json.loads(iso_proc.stdout)
            iso_path = Path(iso_doc["isolatedPath"])
            self.assertTrue(iso_doc["readOnly"])

            try:
                ver_proc = subprocess.run(
                    [
                        sys.executable,
                        str(PROJECT / "scripts" / "krineon"),
                        "--compact",
                        "isolate-checkout",
                        "--source",
                        str(iso_path),
                        "--verify",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=30,
                )
                self.assertEqual(ver_proc.returncode, 0, f"{ver_proc.stdout}\n{ver_proc.stderr}")
                self.assertTrue(json.loads(ver_proc.stdout)["clean"])

                srch_proc = subprocess.run(
                    [
                        sys.executable,
                        str(PROJECT / "scripts" / "krineon"),
                        "--compact",
                        "search",
                        "--source",
                        str(repo),
                        "--pattern",
                        "SENTINEL_TOKEN",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=30,
                )
                self.assertEqual(srch_proc.returncode, 0, f"{srch_proc.stdout}\n{srch_proc.stderr}")
                srch_doc = json.loads(srch_proc.stdout)
                self.assertEqual(
                    sorted(m["filePath"] for m in srch_doc["matches"]),
                    ["src/handler.c", "src/parser.rs"],
                )
            finally:
                remove_isolated_checkout(iso_path)


if __name__ == "__main__":
    unittest.main()
