"""Chains in a campaign: planning, the CLI, exports, staleness, the finish gate and the daemon."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import threading
import unittest
from pathlib import Path
from typing import Any

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.cli import main
from krineon.discovery.blindspots import run_blindspot_audit
from krineon.discovery.chains import plan_chains
from krineon.discovery.surfaces import finish_campaign
from krineon.export import export_markdown, export_sarif
from krineon.kernel import IngressSpec, KernelError, OracleId, TargetKind, TargetSpec, VerifyAttestClient, VerifyAttestServer
from krineon.store import CampaignStore, get_node, lifecycle_index, transition_lifecycle
from krineon.store.chains import Capability, dismiss_chain, record_primitive, undecided_chains
from tests.test_web_oracles import containers, leaked
from tests.test_chains import LEAK_LINE, ChainCase, one_line_patch, step

STAGE = "PUT a.plugin\n# {krineonNonce}\n{krineonCanaryBin}\n"


class CampaignCase(ChainCase):
    def setUp(self) -> None:
        super().setUp()
        self.campaign = self.root / "camp"
        self.store = CampaignStore(self.campaign)
        self.addCleanup(self.store.close)

    def cli(self, *args: str, code: int = 0) -> dict[str, Any]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(["--compact", "--campaign", str(self.campaign), *args]), code, out.getvalue())
        return json.loads(out.getvalue())

    def lead(self, title: str, requires: list[str], produces: list[str], **extra: Any) -> str:
        return self.store.record_lead(title=title, summary="s", requires=requires, produces=produces, **extra)["id"]

    def confirmed(self, spec: str, oracle: OracleId, witness: bytes) -> str:
        receipt = self.kernel.verify(spec, oracle, witness).to_dict()
        self.assertEqual(receipt["status"], "confirmed", receipt["reason"])
        return self.store.record_receipt(receipt, file_path="app.py", start_line=9)["id"]


class PlannerTests(CampaignCase):
    def titles(self, plan: dict[str, Any]) -> list[list[str]]:
        return [[get_node(self.store.conn, s["id"])["payload"]["title"] for s in c["steps"]] for c in plan["chains"]]

    def test_capabilities_match_by_class_boundary_and_subject(self) -> None:
        cases = [
            ("secret", "secret@admin:token", True),
            ("secret@user", "secret@admin", False),
            ("file-write:/etc/app", "file-write:/etc/app/plugins/x", True),
            ("file-write:/etc/app", "file-write:/etc/application", False),
            ("session:a", "session:b", False),
            ("secret", "session", False),
        ]
        for have, need, expected in cases:
            with self.subTest(have=have, need=need):
                self.assertEqual(Capability.parse(have).satisfies(Capability.parse(need)), expected)
        for bad in ("magic", "secret@", "secret:", "", "Secret"):
            with self.subTest(bad), self.assertRaises(ValueError):
                Capability.parse(bad)

    def test_several_hops_and_two_requirements_are_ordered(self) -> None:
        self.lead("run", ["session@admin", "file-write:/srv/plugins"], ["code-exec"])
        self.lead("login", ["secret@admin"], ["session@admin"])
        self.lead("leak", [], ["secret@admin"])
        self.lead("upload", ["session@admin"], ["file-write:/srv/plugins"])
        plan = plan_chains(self.store, goals=["code-exec"])
        self.assertEqual(self.titles(plan), [["leak", "login", "upload", "run"]])
        self.assertEqual(plan["gaps"], [])
        todo = " ".join(plan["chains"][0]["template"]["todo"])
        self.assertIn("capture secret@admin, then use {s1.NAME} in the witness of s2", todo)
        self.assertEqual(self.titles(plan_chains(self.store, goals=["code-exec"], max_hops=3)), [])
        assumed = plan_chains(self.store, goals=["code-exec"], assume=["session@admin"])
        self.assertEqual(self.titles(assumed), [["upload", "run"]])

    def test_the_one_missing_capability_is_named(self) -> None:
        self.lead("run", ["file-write"], ["code-exec"])
        self.lead("upload", ["session"], ["file-write"])
        plan = plan_chains(self.store)
        self.assertEqual(plan["chains"], [])
        self.assertEqual([gap["missing"] for gap in plan["gaps"]], ["session"])

    def test_two_missing_capabilities_are_named_together(self) -> None:
        self.lead("run", ["file-write", "session"], ["code-exec"])
        gap = plan_chains(self.store)["gaps"][0]
        self.assertEqual((gap["missing"], gap["needs"]), ("file-write + session", ["file-write", "session"]))

    def test_a_match_that_assumes_a_role_says_so_and_comes_last(self) -> None:
        self.lead("run", ["session@admin"], ["code-exec"])
        self.lead("any login", [], ["session"])
        self.lead("admin login", [], ["session@admin"])
        plan = plan_chains(self.store, goals=["code-exec"])
        self.assertEqual(self.titles(plan), [["admin login", "run"], ["any login", "run"]])
        exact, loose = plan["chains"]
        self.assertEqual(exact["assumptions"], [])
        self.assertEqual(loose["assumptions"], ["s2 needs session@admin, but s1 only says session"])
        self.assertIn("check: s2 needs session@admin", " ".join(loose["template"]["todo"]))

    def test_cycles_and_large_stores_end(self) -> None:
        self.lead("a", ["secret"], ["session"])
        self.lead("b", ["session"], ["secret", "code-exec"])
        self.assertEqual(plan_chains(self.store)["chains"], [])
        for index in range(60):
            self.lead(f"n{index}", ["state-write", "secret", "session"], ["state-write", "secret", "session", "code-exec"])
        self.lead("start", [], ["secret", "session", "state-write"])
        plan = plan_chains(self.store, max_hops=8)
        self.assertTrue(plan["searchTruncated"])
        self.assertEqual({len(chain["steps"]) for chain in plan["chains"]}, {2})

    def test_compose_matches_are_ideas_and_never_saved(self) -> None:
        source = self.root / "tree"
        source.mkdir()
        (source / "web.py").write_text(
            "import subprocess\n@app.post('/set')\ndef save():\n    open('/etc/agent/env', 'w').write(request.data)\n"
            "@app.post('/go')\ndef go():\n    subprocess.run(['systemctl', 'restart', request.args['u']])\n"
        )
        (source / "agent.service").write_text("[Service]\nUser=root\nEnvironmentFile=/etc/agent/env\nExecStart=/usr/bin/agent\n")
        result = self.cli("compose", "--source", str(source))["capabilityChains"]
        self.assertTrue(result["chains"])
        self.assertTrue(all(s["evidence"] == "observed" for c in result["chains"] for s in c["steps"]))
        self.assertEqual(self.cli("chain", "show")["chains"], [])
        self.assertEqual(self.cli("chain", "plan")["primitives"], 0)

    def test_unknown_capabilities_and_dependencies_are_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "must be CLASS"):
            self.lead("x", ["root-shell"], [])
        with self.assertRaisesRegex(ValueError, "not in the store"):
            self.lead("x", [], [], depends_on=["VRD-0000"])
        with self.assertRaisesRegex(ValueError, "not a standing confirmed verdict"):
            record_primitive(self.store, "VRD-0000", produces=["secret"])


class ChainCampaignTests(CampaignCase):
    def chain_file(self) -> tuple[Path, dict[str, Any], list[str]]:
        """Record two leads, let the planner connect them, and fill in its template."""
        self.register("store")
        self.register("load")
        leads = []
        for title, spec, line, flags in (
            ("Any upload lands in the plugin directory", "store", 9, ["--produces", "file-write"]),
            ("Every plugin is run", "load", 14, ["--requires", "file-write", "--produces", "code-exec"]),
        ):
            location = ["--file-path", "app.py", "--start-line", str(line), "--spec-id", spec]
            leads.append(self.cli("record-lead", "--title", title, "--summary", "s", *location, *flags)["id"])
        plan = self.cli("chain", "plan", "--output", str(self.root / "plans"))
        self.assertEqual([[s["id"] for s in c["steps"]] for c in plan["chains"]], [leads])
        path = Path(plan["chains"][0]["file"])
        template = json.loads(path.read_text())
        self.assertEqual([s["specId"] for s in template["steps"]], ["store", "load"])
        self.assertIn("choose the terminalOracle", " ".join(template["todo"]))
        template["terminalOracle"] = "native-command-exec"
        template["steps"][0]["witness"] = STAGE
        template["steps"][0]["postcondition"] = "staged-write"
        (path.parent / "load.txt").write_text("load")
        template["steps"][1]["witness"] = {"file": "load.txt"}
        path.write_text(json.dumps(template))
        return path, template, leads

    def test_from_leads_to_a_verdict_and_exports(self) -> None:
        path, template, leads = self.chain_file()
        self.store.upsert_node(
            "HYP-CHAIN-1", "hypothesis", fingerprint="h", payload={"stage": "compose-attack-graph", "complete": True, "filePath": "app.py"}
        )
        lens = "unverified-compositional-chains"
        self.assertIn(lens, json.dumps(run_blindspot_audit(self.store, self.src)))
        receipt = self.cli("chain", "verify", "--chain", str(path), "--hypothesis", "HYP-CHAIN-1")
        self.assertEqual(receipt["status"], "confirmed")
        self.assertEqual(receipt["chainId"], template["chainId"])
        self.assertNotIn(lens, json.dumps(run_blindspot_audit(self.store, self.src)))
        self.assertEqual([e["dstId"] for e in self.store.list_edges(src_id=receipt["chainId"], relation="chain_step")], sorted(leads))

        result = export_sarif(self.store)["runs"][0]["results"][0]
        flow = result["codeFlows"][0]["threadFlows"][0]["locations"]
        self.assertEqual([x["location"]["physicalLocation"]["region"]["startLine"] for x in flow], [9, 14])
        self.assertEqual([x["logicalLocations"][0]["name"] for x in result["relatedLocations"]], ["s1", "s2"])
        self.assertEqual(result["properties"]["chain"]["necessaryLinks"], 2)
        report = export_markdown(self.store)
        self.assertIn("| 1 | `s1` | `store` | `app.py:9` | gone (2 runs) | not run |", report)
        self.assertIn("2 necessary links, 0 of them proven defects", report)

        # A withdrawn link takes the chain with it, until the whole chain is proven again.
        self.cli("lifecycle", "--state", "WITHDRAWN", "--finding-id", leads[0], "--actor", "alice", "--reason", "upload is restricted")
        states = lifecycle_index(self.store)
        self.assertEqual((states[receipt["verdictId"]], states[receipt["chainId"]]), ("STALE", "STALE"))
        self.assertEqual(export_sarif(self.store)["runs"][0]["results"], [])
        self.assertIn(lens, json.dumps(run_blindspot_audit(self.store, self.src)))
        self.cli("chain", "verify", "--chain", str(path))
        self.assertEqual(len(export_sarif(self.store)["runs"][0]["results"]), 1)
        self.cli("lifecycle", "--state", "WITHDRAWN", "--finding-id", receipt["verdictId"], "--actor", "alice", "--reason", "wrong")
        self.cli("chain", "verify", "--chain", str(path))
        self.assertEqual(export_sarif(self.store)["runs"][0]["results"], [])

    def test_a_chain_file_must_match_its_plan_and_its_primitives(self) -> None:
        path, template, leads = self.chain_file()
        with self.assertRaisesRegex(ValueError, "privileged execution"):
            from krineon.store.chains import record_chain_receipt

            self.store.upsert_node("HYP-CHAIN-1", "hypothesis", fingerprint="h", payload={})
            record_chain_receipt(self.store, {"oracleId": "web-xss"}, [], hypothesis="HYP-CHAIN-1")
        template["steps"][0]["primitiveId"] = leads[1]
        path.write_text(json.dumps(template))
        with contextlib.redirect_stderr(io.StringIO()) as err:
            try:
                code = main(["--compact", "--campaign", str(self.campaign), "chain", "verify", "--chain", str(path)])
            except ValueError as exc:
                code, _ = 2, err.write(str(exc))
        self.assertNotEqual(code, 0)
        self.assertIn("is a bug in load, not in store", err.getvalue())

    def test_the_documented_example_works(self) -> None:
        self.server("web", spec_id="app")
        text = (PROJECT / "references" / "chains.md").read_text(encoding="utf-8")
        path = self.root / "chain.json"
        path.write_text(text.split("```json\n")[1].split("```")[0])
        (self.root / "leak.patch").write_text(one_line_patch(LEAK_LINE, "body = '{}'"))
        receipt = self.cli("chain", "verify", "--chain", str(path))
        self.assertEqual([link["evidence"] for link in receipt["differentialMatrix"]["chain"]["steps"]], ["patch", "final-effect"])

    def test_two_chains_at_the_same_place_are_both_reported(self) -> None:
        self.register("store")
        self.register("load")
        for name in ("a", "b"):
            steps = [step("stage", "store", STAGE.replace("a.plugin", f"{name}.plugin")), step("load", "load", "load")]
            self.store.record_receipt(self.verify("native-command-exec", steps), file_path="app.py", start_line=3)
        self.assertEqual(len(export_sarif(self.store)["runs"][0]["results"]), 2)

    def test_finish_waits_for_chains_of_confirmed_bugs(self) -> None:
        self.register("write", spec_id="race")
        self.register("write")
        leak = self.confirmed("race", OracleId.NATIVE_PATH_ESCAPE, b"{krineonProtectedDir}/x|{krineonNonce}")
        write = self.confirmed("write", OracleId.NATIVE_PATH_ESCAPE, b"{krineonProtectedDir}/x|{krineonNonce}")
        self.assertEqual(record_primitive(self.store, leak)["payload"]["produces"], ["file-write"])
        first = self.cli("chain", "record", "--verdict", leak, "--produces", "secret", "--surface", "stdin")
        self.assertEqual(first["payload"]["declared"], ["secret"])
        self.cli("chain", "record", "--verdict", write, "--requires", "secret", "--produces", "file-write")
        blockers = " ".join(finish_campaign(self.store, self.src)["blockers"])
        self.assertIn("1 possible chain(s) of confirmed bugs are open", blockers)
        (chain_id,) = undecided_chains(self.store)
        with self.assertRaisesRegex(ValueError, "actor and a reason"):
            dismiss_chain(self.store, chain_id, actor="alice", reason=" ")
        self.cli("chain", "dismiss", "--chain-id", chain_id, "--actor", "alice", "--reason", "the write needs no secret")
        self.assertNotIn("chain(s)", " ".join(finish_campaign(self.store, self.src)["blockers"]))

    def test_dependents_become_stale_through_every_kind_of_id(self) -> None:
        self.register("write")
        verdict = self.confirmed("write", OracleId.NATIVE_PATH_ESCAPE, b"{krineonProtectedDir}/x|{krineonNonce}")
        lead = self.lead("next", ["file-read"], ["secret"], depends_on=[verdict])
        primitive = record_primitive(self.store, verdict, produces=["file-read"])["id"]
        derivation = get_node(self.store.conn, "DRV-" + verdict[4:])["fingerprint"]
        cascaded = transition_lifecycle(self.store, derivation, "REFUTED", actor="bob", reason="lab artifact")["cascaded"]
        self.assertEqual(set(cascaded), {lead, primitive})
        self.assertEqual(plan_chains(self.store)["primitives"], 0)

    def test_the_daemon_verifies_chains(self) -> None:
        self.register("store")
        self.register("load")
        endpoint = self.root / "v.sock"
        server = VerifyAttestServer(endpoint, self.kernel, allowed_uids={os.getuid()})
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        client = VerifyAttestClient(endpoint)
        steps = [step("stage", "store", STAGE), step("load", "load", "load")]
        chain = {"terminalOracle": "native-command-exec", "sharedTopology": "workspace", "steps": steps}
        receipt = client.verify_chain(chain)
        self.assertEqual((receipt["status"], receipt["trustBoundary"]), ("confirmed", "local-unisolated"))
        with self.assertRaisesRegex(KernelError, "at least two links"):
            client.verify_chain({**chain, "steps": steps[:1]})


class ContainerChainTests(CampaignCase):
    def setUp(self) -> None:
        super().setUp()
        docker = shutil.which("docker")
        command = [docker or "false", "image", "inspect", "ubuntu:22.04", "--format", "{{index .RepoDigests 0}}"]
        listing = subprocess.run(command, capture_output=True, text=True, check=False)
        if listing.returncode or "@sha256:" not in listing.stdout:
            self.skipTest("docker with a pulled ubuntu:22.04 image is required")
        self.docker, self.revision = docker, listing.stdout.strip()

    def image(self, spec_id: str, *argv: str, kind: str = "stdin") -> None:
        self.kernel.registry.register(
            TargetSpec(
                spec_id=spec_id,
                kind=TargetKind.OCI_IMAGE,
                source_uri="docker://ubuntu",
                revision=self.revision,
                ingress=IngressSpec(kind=kind, argv=argv),
                benign_baseline=b"" if kind == "http-server" else b"hello\n",
            )
        )

    def test_a_pinned_image_can_write_the_canary_receipt(self) -> None:
        # It runs as its own user, not as the user of the Verifier. This used to be refuted.
        self.image("sh", "sh", "-c", 'read x; if [ "$x" != hello ]; then $x; fi; true')
        receipt = self.kernel.verify("sh", OracleId.NATIVE_COMMAND_EXEC, b"{krineonCanaryBin}\n", require_sandbox=True)
        self.assertEqual(receipt.to_dict()["status"], "confirmed", receipt.reason)

    def test_containers_share_the_workspace_of_one_run(self) -> None:
        server = (
            "use IO::Socket; my $s = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => $ARGV[0], Listen => 9, "
            "ReuseAddr => 1) or die; while (my $c = $s->accept) { my ($n, $b) = (0, ''); while (<$c>) { "
            "$n = $1 if /^Content-Length: (\\d+)/i; last if /^\\r?$/ } read($c, $b, $n) if $n; "
            "if ($b) { open(my $f, '>', \"$ARGV[1]/plugin\"); print $f $b; close $f } "
            "print $c \"HTTP/1.1 200 OK\\r\\nContent-Length: 2\\r\\nConnection: close\\r\\n\\r\\nok\"; close $c }"
        )
        self.image("upload", "perl", "-e", server, "{port}", "{allowedDir}", kind="http-server")
        self.image("cron", "sh", "-c", "read x; if [ \"$x\" = load ]; then sh {allowedDir}/plugin; fi; true")
        before = containers()
        upload = {"steps": [{"method": "POST", "path": "/", "body": "# {krineonNonce}\n{krineonCanaryBin}\n"}]}
        steps = [step("upload", "upload", upload, postcondition="staged-write"), step("cron", "cron", "load\n")]
        document = {"terminalOracle": "native-command-exec", "sharedTopology": "workspace", "steps": steps}
        receipt = self.kernel.verify_chain(document, require_sandbox=True).to_dict()
        self.assertVerdict(receipt, "confirmed", "2 necessary links")
        self.assertEqual({r["sandboxKind"] for r in receipt["telemetryBlobs"]["witnessRuns"]}, {"container-docker"})
        self.assertEqual(leaked(before), set())


if __name__ == "__main__":
    unittest.main()
