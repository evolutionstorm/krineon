"""Coverage ledger, finish gate, bug-class guides, and the web oracles the guides rely on."""

from __future__ import annotations

import contextlib
import io
import json
import re
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.cli import main
from krineon.discovery import run_blindspot_audit, run_composition_analysis, run_prepass
from krineon.discovery.research_loop import (
    add_notebook_entry,
    advance_epoch,
    push_tension,
    record_territory_map,
    submit_subsystem_challenge,
    submit_tension,
)
from krineon.discovery.surfaces import discover_surfaces, finish_campaign, seed_ledger
from krineon.kernel import IngressSpec, KernelError, OracleId, ProofKernel, TargetKind, TargetSpec
from krineon.kernel.drivers.http_lab import parse_plan
from krineon.store import CampaignStore, transition_lifecycle
from krineon.store.coverage import BUG_CLASSES, SURFACE_KINDS, add_surface, audit_ledger, coverage_status, mark_cells

NEXT_APP = {
    "app/(shop)/api/items/[id]/route.ts": "export async function GET() {}\nexport const POST = async () => {}\n",
    "app/search/page.tsx": "export default async function P({ searchParams }) { return <p/> }\n",
    "app/about/page.tsx": "export default function P() { return <p/> }\n",
    "src/pages/api/users/index.ts": "export default function handler(req, res) {}\n",
    "pages/post/[slug].js": "export default function P() {}\n",
    "pages/index.js": "export async function getServerSideProps() {}\n",
    "pages/static.js": "export default function P() {}\n",
    "pages/_app.js": "export default function A({ router }) { useRouter() }\n",
    "app/me/page.jsx": "export default async function P() { (await cookies()).get('u') }\n",
    "apps/web/proxy.js": "export function proxy(request) {}\n",
    "lib/proxy.js": "export const agent = 1\n",
    "lib/actions.ts": "'use server'\nexport async function save(form) {}\n",
    "middleware.ts": "import { NextResponse } from 'next/server'\nexport function middleware() {}\n",
    "server.js": "app.get('/health', h)\nserver.get('config-key')\n",
    "lib/util.ts": "// 'use server' is only mentioned here\nexport const x = 1\n",
    ".next/server/app/search/page.js": "export default function P({ searchParams }) {}\n",
    "app/api/items/__tests__/route.ts": "export async function GET() {}\n",
}


class LedgerCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.src = self.root / "src-tree"
        self.src.mkdir()
        self.store = CampaignStore(self.root / "campaign")
        self.addCleanup(self.store.close)

    def write(self, files: dict[str, str]) -> None:
        for rel, text in files.items():
            path = self.src / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")

    def verdict(self, oracle: str, status: str = "confirmed", seed: str = "a") -> str:
        receipt = {"status": status, "derivationSha256": seed * 64, "targetSpecId": "t", "oracleId": oracle, "differentialMatrix": {}}
        return str(self.store.record_receipt(receipt)["id"])

    def mark(self, surface: str, bug_class: str, status: str, **kwargs: Any) -> list[dict[str, Any]]:
        args = {"actor": "alice", "notes": "checked by hand", **kwargs}
        return mark_cells(self.store, surfaces=[surface], bug_classes=[bug_class], status=status, **args)

    def cli(self, *argv: str) -> tuple[int, dict[str, Any], str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["--compact", "--campaign", str(self.store.root), *argv])
        return code, json.loads(out.getvalue() or "{}"), err.getvalue()


class LedgerTests(LedgerCase):
    def test_entry_points_are_found_and_seeding_keeps_decisions(self) -> None:
        self.write(NEXT_APP)
        found = {(s["filePath"], s["name"]) for s in discover_surfaces(self.store, self.src)["surfaces"] if s["kind"] != "codebase"}
        self.assertEqual(
            found,
            {
                ("app/(shop)/api/items/[id]/route.ts", "GET|POST /api/items/[id]"),
                ("app/search/page.tsx", "page /search"),
                ("src/pages/api/users/index.ts", "ANY /api/users"),
                ("pages/post/[slug].js", "page /post/[slug]"),
                ("pages/index.js", "page /"),
                ("app/me/page.jsx", "page /me"),
                ("apps/web/proxy.js", "Next.js middleware"),
                ("lib/actions.ts", "server actions"),
                ("middleware.ts", "Next.js middleware"),
                ("server.js", "route /health"),
            },
        )
        self.assertEqual(seed_ledger(self.store, self.src)["created"], 11)  # and one row for the whole codebase
        first = audit_ledger(self.store)["items"][0]
        self.mark(first["surfaceId"], first["bugClass"], "waived")
        self.assertEqual(seed_ledger(self.store, self.src)["created"], 0)
        self.assertEqual(audit_ledger(self.store)["counts"]["waived"], 1)

    def test_clean_needs_real_evidence(self) -> None:
        self.write({"a.c": "void f(char *d, char *s) { strcpy(d, s); }\n"})
        run_prepass(self.store, self.src, enable_external_scanners=False)
        scan_hit = self.store.conn.execute("SELECT id FROM nodes WHERE kind = 'lead'").fetchone()[0]
        surface = add_surface(self.store, kind="native", name="f", file_path="a.c")["surfaceId"]
        empty = self.store.put_blob(b"")
        prose = self.store.put_blob(b"looks clean to me")
        for label, evidence in {
            "nothing": [],
            "a scan hit": [scan_hit],
            "an unknown ID": ["VRD-x"],
            "an empty file": [empty],
            "prose-only blob": [prose],
        }.items():
            with self.subTest(label), self.assertRaises(ValueError):
                self.mark(surface, "memory-safety", "clean", evidence=evidence, guards=["a.c:1-1"], source_root=self.src)
        with self.assertRaises(ValueError):
            self.mark(surface, "memory-safety", "clean", evidence=[self.verdict("asan-fault")], guards=["a.c:1-1"], source_root=self.src)
        # Executable refuted verdict WITHOUT --guard is also refused on stateful surfaces
        refuted_v = self.verdict("asan-fault", "refuted", "b")
        with self.assertRaises(ValueError):
            self.mark(surface, "memory-safety", "clean", evidence=[refuted_v], source_root=self.src)
        # Executable refuted verdict + structured --guard succeeds
        self.mark(surface, "memory-safety", "clean", evidence=[refuted_v], guards=["a.c:1-1"], source_root=self.src)
        self.assertEqual(audit_ledger(self.store)["counts"]["clean"], 1)

    def test_vulnerable_needs_a_matching_verdict_and_reopens_when_retracted(self) -> None:
        surface = add_surface(self.store, kind="web", name="GET /x")["surfaceId"]
        note = self.store.put_blob(b"I am sure")
        wrong, refuted = self.verdict("web-xss", seed="c"), self.verdict("web-sql-injection", "refuted", "d")
        for evidence in (note, wrong, refuted):
            with self.subTest(evidence), self.assertRaises(ValueError):
                self.mark(surface, "sql-injection", "vulnerable", evidence=[evidence])
        proof = self.verdict("web-sql-injection")
        self.mark(surface, "sql-injection", "vulnerable", evidence=[proof])
        for status in ("clean", "waived", "untested"):
            with self.subTest(status), self.assertRaises(ValueError):
                self.mark(surface, "sql-injection", status, evidence=[note])
        transition_lifecycle(self.store, proof, "REFUTED", actor="bob", reason="wrong target")
        cell = next(c for c in audit_ledger(self.store)["items"] if c["bugClass"] == "sql-injection")
        self.assertEqual((cell["status"], cell["reopened"]), ("untested", "its confirmed verdict no longer stands"))

    def test_only_waivers_accept_all_and_they_keep_decided_cells(self) -> None:
        refuted_v = self.verdict("web-authz-mutation", "refuted", "e")
        one = add_surface(self.store, kind="web", name="GET /1")["surfaceId"]
        two = add_surface(self.store, kind="web", name="GET /2")["surfaceId"]
        self.mark(one, "oauth", "clean", evidence=[refuted_v], guards=["app.js:1-1"])
        # --surface all bulk waivers are banned in v2.4 (P0-5)
        with self.assertRaisesRegex(ValueError, "--surface all bulk waivers are banned"):
            self.mark("all", "oauth", "clean", evidence=[refuted_v], guards=["app.js:1-1"])
        with self.assertRaisesRegex(ValueError, "--surface all bulk waivers are banned"):
            self.mark("all", "oauth", "waived", notes="no OAuth flow")
        with self.assertRaisesRegex(ValueError, "--surface all bulk waivers are banned"):
            self.mark("all", "all", "waived")
        # Per-surface `--bug-class all` waiver still works and preserves already-decided cells on that surface
        waived_on_one = self.mark(one, "all", "waived", notes="no other web classes apply")
        self.assertGreater(len(waived_on_one), 1)
        self.assertEqual(self.mark(two, "oauth", "waived", notes="no OAuth on /2")[0]["status"], "waived")
        counts = audit_ledger(self.store)["counts"]
        self.assertEqual(counts["clean"], 1)
        self.assertEqual(counts["waived"], len(waived_on_one) + 1)

    def _complete_epochs_for_server_js(self) -> None:
        record_territory_map(
            self.store,
            source_root=self.src,
            file_path="server.js",
            start_line=1,
            end_line=1,
            actor="alice",
            invariants="single GET route without auth state",
            state_flow="http request -> route handler",
        )
        add_notebook_entry(self.store, module="server.js", category="invariant", subject="route", note="static handler", site="server.js:1", source_root=self.src, actor="alice")
        t = push_tension(self.store, title="Check route /a", site="server.js:1", question="Can /a inject SQL?", source_root=self.src, actor="alice")
        advance_epoch(self.store, self.src)
        self.store.upsert_node("EXP-srv-1", "experiment", fingerprint="srv-1", payload={"stage": "experiment", "origin": "ai-bespoke", "actor": "alice", "targetReached": True, "reached": True, "executedLinesByFile": {"server.js": [1]}, "touchedFiles": ["server.js"]})
        self.store.upsert_node("EXP-chal-1", "experiment", fingerprint="chal-1", payload={"stage": "experiment", "origin": "ai-bespoke", "actor": "challenger-b", "targetReached": True, "reached": True, "executedLinesByFile": {"server.js": [1]}, "touchedFiles": ["server.js"]})
        submit_tension(self.store, tension_id=t["tensionId"], worker="alice", resolution="falsified-safe", evidence="EXP-srv-1", guards=("server.js:1-1",), notes="tested", source_root=self.src)
        advance_epoch(self.store, self.src)
        submit_subsystem_challenge(self.store, subsystem="server.js", challenger="challenger-b", verdict="ATTEST_DEEP", counter_experiment="EXP-chal-1", notes="attested", source_root=self.src)

    def test_finish_fails_closed(self) -> None:
        self.write({"server.js": "app.get('/a', h)\n"})
        self.assertRegex(" ".join(finish_campaign(self.store)["blockers"]), "no coverage ledger.*pass --source")
        blockers = finish_campaign(self.store, self.src)["blockers"]
        self.assertGreaterEqual(len(blockers), 2, blockers)

        seed_ledger(self.store, self.src)
        surface, codebase = (next(c["surfaceId"] for c in audit_ledger(self.store)["items"] if c["surface"] == n) for n in ("route /a", "whole codebase"))
        self.mark(surface, "all", "waived")
        refuted_v = self.verdict("web-sql-injection", "refuted", "f")
        self.mark(surface, "sql-injection", "untested")
        self.assertIn("8 of 23 cells are untested", finish_campaign(self.store, self.src)["blockers"])
        self.mark(codebase, "all", "waived")
        self.assertIn("1 of 23 cells are untested", finish_campaign(self.store, self.src)["blockers"])
        self.mark(surface, "sql-injection", "clean", evidence=[refuted_v], guards=["server.js:1-1"], source_root=self.src)
        # Still blocked until 3-epoch territory map + tension + challenger attestation complete (v2.4)
        self.assertFalse(finish_campaign(self.store, self.src)["finished"])
        self._complete_epochs_for_server_js()
        self.assertTrue(finish_campaign(self.store, self.src)["finished"], finish_campaign(self.store, self.src))
        self.assertTrue(coverage_status(self.store)["finished"])

        # A new route is missing from the ledger, and it changes the file that was reviewed.
        self.write({"server.js": "app.get('/a', h)\napp.post('/b', h)\n"})
        self.assertFalse(coverage_status(self.store)["finished"])
        result = finish_campaign(self.store, self.src)
        self.assertEqual([s["name"] for s in result["missingSurfaces"]], ["route /b"])
        self.assertIn("1 of 23 cells are untested", result["blockers"])

    def test_cli_round_trip(self) -> None:
        self.write({"server.js": "app.get('/a', h)\n"})
        source = ("--source", str(self.src))
        self.assertEqual(self.cli("finish", *source)[0], 1)
        self.assertEqual(self.cli("coverage", "seed", *source)[1]["created"], 2)
        shown = self.cli("coverage", "show", *source)[1]
        self.assertEqual(shown["bugClasses"]["xxe"]["guide"], "references/bug-classes/xxe.md")
        note = self.root / "notes.md"
        note.write_text("traced", encoding="utf-8")
        decide = ("--surface", shown["open"][0]["surfaceId"], "--actor", "alice", "--notes", "traced")
        code, _, err = self.cli("coverage", "mark", *decide, "--bug-class", "xss", "--status", "clean", *source)
        self.assertEqual((code, "clean requires evidence" in err), (2, True), err)
        # Prose-only markdown note is refused on all surfaces!
        code_prose, _, err_prose = self.cli("coverage", "mark", *decide, "--bug-class", "xss", "--status", "clean", "--evidence-file", str(note), "--guard", "server.js:1-1", *source)
        self.assertEqual((code_prose, "executable dynamic evidence" in err_prose), (2, True), err_prose)
        # Executable dynamic evidence (refuted verdict) + structured --guard succeeds!
        refuted_v = self.verdict("web-xss", "refuted", "g")
        clean = ("--bug-class", "xss", "--status", "clean", "--evidence", refuted_v, "--guard", "server.js:1-1")
        self.assertEqual(self.cli("coverage", "mark", *decide, *clean, *source)[0], 0)
        waive = ("--surface", shown["open"][0]["surfaceId"], "--bug-class", "all", "--status", "waived", "--actor", "alice", "--notes", "demo")
        self.assertEqual(self.cli("coverage", "mark", *waive)[1]["changed"], 15)
        code, result, _ = self.cli("finish", *source)
        self.assertEqual(code, 1)
        self.assertIn("7 of 23 cells are untested", result["blockers"])
        codebase = result["open"][0]["surfaceId"]
        self.assertEqual(self.cli("coverage", "mark", "--surface", codebase, *waive[2:])[1]["changed"], 7)
        self._complete_epochs_for_server_js()
        code, result, _ = self.cli("finish", *source)
        self.assertEqual((code, result["finished"]), (0, True), result)
        self.assertTrue(self.cli("status")[1]["coverage"]["finished"])
        report = self.root / "report.md"
        self.cli("export", "--format", "markdown", "--output", str(report))
        self.assertIn("- **Coverage:** 0 untested, 1 clean, 0 vulnerable, 22 waived (finished)", report.read_text(encoding="utf-8"))

    def test_scans_do_not_count_as_examined(self) -> None:
        self.write(
            {
                "a.py": "import subprocess\nsubprocess.run(cmd, shell=True)\n",
                "b.js": "el.innerHTML = value\napp.get('/b', h)\n",
                "c.js": "export const c = 1\n",
            }
        )

        def examined() -> int:
            return run_blindspot_audit(self.store, self.src)["coverage"]["examinedProductionFiles"]

        self.assertEqual(examined(), 0)
        run_prepass(self.store, self.src, enable_external_scanners=False)
        run_composition_analysis(self.store, self.src)
        report = run_blindspot_audit(self.store, self.src)
        self.assertEqual(report["coverage"]["examinedProductionFiles"], 0, report["coverage"])
        self.assertEqual(report["coverage"]["scannerOnlyFiles"], 2)
        self.assertIn("coverage-ledger", {b["lens"] for b in report["blindspots"]})

        surface = add_surface(self.store, kind="web", name="route /b", file_path="b.js")["surfaceId"]
        self.mark(surface, "oauth", "waived")
        self.assertEqual(examined(), 0, "a waiver is not a review")
        refuted_v = self.verdict("web-xss", "refuted", "h")
        self.mark(surface, "xss", "clean", evidence=[refuted_v], guards=["b.js:1-2"], source_root=self.src)
        self.assertEqual(examined(), 1)
        self.store.record_lead(title="Shell command", summary="cmd comes from argv", file_path="a.py")
        self.assertEqual(examined(), 2)


class GuideTests(unittest.TestCase):
    def test_every_class_links_a_guide_and_an_oracle(self) -> None:
        self.assertEqual({o for c in BUG_CLASSES.values() for o in c.oracles}, set(OracleId))
        self.assertEqual({k for c in BUG_CLASSES.values() for k in c.surfaces}, set(SURFACE_KINDS))
        index = (PROJECT / "references" / "bug-classes.md").read_text(encoding="utf-8")
        rows = dict(re.findall(r"^\| `([a-z-]+)` \| (.+) \|$", index, re.MULTILINE))
        self.assertEqual(set(rows), set(BUG_CLASSES))
        for class_id, item in BUG_CLASSES.items():
            with self.subTest(class_id):
                self.assertTrue((PROJECT / item.guide).is_file(), item.guide)
                listed = re.findall(r"`([a-z0-9-]+)`", rows[class_id])
                self.assertEqual(listed, [o.value for o in item.oracles])
                self.assertIn(f"({item.guide.removeprefix('references/')})", rows[class_id])
                if "bug-classes/" in item.guide:
                    guide = (PROJECT / item.guide).read_text(encoding="utf-8")
                    self.assertEqual([o.value for o in item.oracles if f"`{o.value}`" not in guide], [])

    def test_guide_witnesses_are_valid_plans(self) -> None:
        for guide in sorted((PROJECT / "references" / "bug-classes").glob("*.md")):
            text = guide.read_text(encoding="utf-8")
            witnesses = re.findall(r"```json\n(.+?)```", text, re.DOTALL)
            self.assertTrue(witnesses, guide.name)
            for raw in witnesses:
                plan = json.loads(raw)
                parse_plan(json.dumps({"steps": plan["actorSteps"]} if "actorSteps" in plan else plan).encode())
            for link in re.findall(r"\]\((\.\./[^)]+)\)", text):
                self.assertTrue((guide.parent / link).resolve().is_file(), f"{guide.name}: {link}")


class _TenantApp(BaseHTTPRequestHandler):
    """Bob may write to a team only after a check, but switching teams during the check defeats it."""

    team: dict[str, str] = {}
    notes: dict[str, str] = {}
    safe = False

    def log_message(self, *args: Any) -> None:
        return

    def reply(self, status: int, body: str) -> None:
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self) -> None:  # noqa: N802
        self.reply(200, self.notes.get("alpha", "") if self.path == "/note" else self.path)

    def do_POST(self) -> None:  # noqa: N802
        user = {"Bearer alice-token": "alice", "Bearer bob-token": "bob"}.get(self.headers.get("Authorization", ""))
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if user is None:
            return self.reply(401, "")
        if self.path == "/team":
            self.team[user] = body
            time.sleep(0.4)
            self.team[user] = {"alice": "alpha", "bob": "beta"}[user]  # rolled back when membership fails
            return self.reply(403, "not a member")
        time.sleep(0.15)
        team = self.team.get(user, "beta") if not self.safe else {"alice": "alpha", "bob": "beta"}[user]
        self.notes["alpha" if user == "alice" else team] = body
        self.reply(200, "saved")


class WebPrincipalTests(LedgerCase):
    def setUp(self) -> None:
        super().setUp()
        _TenantApp.team, _TenantApp.notes, _TenantApp.safe = {}, {}, False
        server = ThreadingHTTPServer(("127.0.0.1", 0), _TenantApp)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.origin = f"http://127.0.0.1:{server.server_port}"
        self.state = self.root / "campaign" / "store" / "verifier"
        self.state.mkdir(parents=True)
        self.principals = self.state / "principals.json"
        self.principals.write_text(
            json.dumps({n: {"tenant": n, "headers": {"Authorization": f"Bearer {n}-token"}} for n in ("alice", "bob")}), encoding="utf-8"
        )
        self.principals.chmod(0o600)
        self.contract = {"allowedOrigins": [self.origin], "maxRequestsPerRun": 6}

    def register(self, baseline: dict[str, Any]) -> None:
        ProofKernel(self.state).registry.register(
            TargetSpec(
                spec_id="app",
                kind=TargetKind.WEB_CONTRACT,
                source_uri=self.origin,
                revision="c" * 64,
                ingress=IngressSpec(kind="http-steps"),
                benign_baseline=json.dumps(baseline).encode(),
                metadata={"webContract": self.contract},
            )
        )

    def verify(self, oracle: str, plan: dict[str, Any]) -> tuple[int, dict[str, Any], str]:
        witness = self.root / "witness.json"
        witness.write_text(json.dumps(plan), encoding="utf-8")
        return self.cli("verify", "--spec-id", "app", "--oracle", oracle, "--witness", str(witness), "--repetitions", "2")

    def plan(self, *actor: dict[str, Any]) -> dict[str, Any]:
        return {
            "ownerPrincipal": "alice",
            "actorPrincipal": "bob",
            "ownerSeedStep": {"method": "POST", "path": "/note", "body": "initial"},
            "ownerStateCheckStep": {"path": "/note"},
            "actorSteps": list(actor),
        }

    def test_race_is_confirmed_only_when_requests_overlap(self) -> None:
        self.register(self.plan({"path": "/x"}))
        switch = {"method": "POST", "path": "/team", "body": "alpha"}
        write = {"method": "POST", "path": "/note", "body": "{verifierCanary}"}
        race = self.plan({"parallel": [switch, write]})
        self.assertEqual(self.verify("web-authz-mutation", self.plan(switch, write))[1]["status"], "refuted")
        self.assertEqual(self.verify("web-authz-mutation", race)[1]["status"], "confirmed")
        _TenantApp.safe = True
        self.assertEqual(self.verify("web-authz-mutation", race)[1]["status"], "refuted")
        code, _, err = self.verify("web-authz-mutation", self.plan({"parallel": [write] * 4}))
        self.assertEqual((code, "maxRequestsPerRun" in err), (2, True), err)

    def test_actor_cannot_plant_the_canary_it_reads(self) -> None:
        self.register(self.plan({"path": "/x"}))
        for path in ("/echo?{verifierCanary}", "/echo?KRINEON-CANARY-{nonce}"):
            result = self.verify("web-cross-tenant-read", self.plan({"path": path}))[1]
            self.assertEqual(result["status"], "refuted", path)
        real = self.plan({"path": "/note"})
        real["ownerSeedStep"]["body"] = "{verifierCanary}"
        self.assertEqual(self.verify("web-cross-tenant-read", real)[1]["status"], "confirmed")

    def test_principals_file_must_be_private_and_never_leaks(self) -> None:
        self.principals.chmod(0o644)
        with self.assertRaisesRegex(KernelError, "chmod 600"):
            ProofKernel(self.state)
        self.principals.chmod(0o600)
        for bad in ('{"alice": "Bearer s3cret-value"}', '{"alice": s3cret-value'):
            self.principals.write_text(bad, encoding="utf-8")
            with self.assertRaises(KernelError) as caught:
                ProofKernel(self.state)
            self.assertNotIn("s3cret", str(caught.exception))
            self.assertIsNone(caught.exception.__cause__)

    def test_malformed_parallel_groups_are_refused(self) -> None:
        step = {"path": "/"}
        for bad in ([step], [step] * 33, "x", [step, {"parallel": [step, step]}], [step, 1]):
            with self.subTest(str(bad)[:40]), self.assertRaises(KernelError):
                parse_plan(json.dumps({"steps": [{"parallel": bad}]}).encode())
        with self.assertRaises(KernelError):
            parse_plan(json.dumps({"steps": [{"parallel": [step] * 32}] * 3}).encode())


if __name__ == "__main__":
    unittest.main()
