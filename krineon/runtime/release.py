"""Give the commit on main its own release: the branch release/VERSION and the tag vVERSION.

Without --push it only checks and shows what it would create. A version is used once: when its
branch or tag exists on the remote, this stops, so that a system that pinned it never sees it change.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path


class ReleaseError(Exception):
    pass


def git(root: Path, *args: str) -> str:
    run = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, check=False)
    if run.returncode != 0:
        raise ReleaseError(f"git {args[0]} failed: {run.stderr.strip()}")
    return run.stdout.strip()


def committed_version(root: Path) -> str:
    """The version in the committed files, which is what a reader of the release gets."""
    found = set()
    for path, pattern in (("pyproject.toml", r'^version = "([^"]+)"'), ("krineon/__init__.py", r'^__version__ = "([^"]+)"')):
        match = re.search(pattern, git(root, "show", f"HEAD:{path}"), re.MULTILINE)
        found.add(match[1] if match else f"nothing in {path}")
    if len(found) != 1 or not re.fullmatch(r"\d+(?:\.\d+){1,2}", version := found.pop()):
        raise ReleaseError("pyproject.toml and krineon/__init__.py must name the same version, such as 1.2 or 1.2.1")
    return version


def release(root: Path, *, push: bool, remote: str = "origin") -> str:
    version = committed_version(root)
    branch, tag = f"refs/heads/release/{version}", f"refs/tags/v{version}"
    commit = git(root, "rev-parse", "HEAD")
    listed = {name: sha for sha, name in (line.split("\t") for line in git(root, "ls-remote", remote).splitlines())}
    if listed.get("refs/heads/main") != commit:
        raise ReleaseError(f"HEAD is not the commit on {remote}/main: push it there first")
    if taken := [name for name in (branch, tag) if name in listed]:
        raise ReleaseError(f"{' and '.join(taken)} exist already: raise the version instead of moving a release")
    if push:
        git(root, "tag", "--annotate", f"v{version}", "--message", f"Krineon {version}", commit)
        try:  # an empty lease means "must not exist", and --atomic creates both or neither
            leases = [f"--force-with-lease={name}:" for name in (branch, tag)]
            git(root, "push", "--atomic", *leases, remote, f"{commit}:{branch}", f"{tag}:{tag}")
        except ReleaseError:
            git(root, "tag", "--delete", f"v{version}")
            raise
    return f"{'created' if push else 'would create'} branch release/{version} and tag v{version} at {commit}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--push", action="store_true", help="create the branch and the tag on the remote")
    args = parser.parse_args(argv)
    try:
        print(release(Path(__file__).resolve().parents[2], push=args.push))
    except ReleaseError as exc:
        print(f"release: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
