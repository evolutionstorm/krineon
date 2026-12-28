"""Library harnesses, invariant mining, differential testing and flow exploration."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.discovery import explore_flow, generate_library_targets, mine_invariants, run_budgeted_hunt, run_differential
from krineon.discovery.disagreement import differing_parts
from krineon.discovery.odd_inputs import OddForms, odd_variants
from krineon.kernel import IngressSpec, KernelError, ProofKernel, TargetKind, TargetSpec
from krineon.store import CampaignStore, list_nodes

LIB_H = """#ifndef TLV_H
#define TLV_H
#include <stddef.h>
#include <stdint.h>
typedef uint8_t tlv_byte;
typedef struct tlv_doc tlv_doc;
typedef struct tlv_ctx { int depth; } tlv_ctx;
typedef struct tlv_reader *tlv_reader_t;
tlv_reader_t tlv_reader_new(const char *encoding);
int tlv_reader_feed(tlv_reader_t reader, const char *data, int len, int final);
void tlv_reader_free(tlv_reader_t reader);
tlv_doc *tlv_parse(const tlv_byte *data, size_t len, int flags);
int tlv_parse_with(tlv_ctx *ctx, const char *text);
void tlv_ctx_init(tlv_ctx *ctx);
size_t tlv_count(const tlv_doc *doc);
int tlv_last(const tlv_doc *doc);
void tlv_free(tlv_doc *doc);
int tlv_decode(const void *in, size_t in_len, char *out, size_t *out_len);
int tlv_load(const char *);
/* wraps gzopen(path) */
int tlv_walk(const tlv_byte *data, size_t len, void (*cb)(int));
int tlv_strict(const tlv_byte *data, size_t len);
int tlv_name(const char *name, int flags);
int tlv_split(const char *text, char separator);
#endif
"""
LIB_C = """#include "tlv.h"
#include <stdlib.h>
#include <string.h>
struct tlv_doc { size_t count; int *types; };
tlv_doc *tlv_parse(const tlv_byte *d, size_t n, int flags) {
    if (n < 4 || memcmp(d, "TLV", 3)) return NULL;
    tlv_doc *doc = malloc(sizeof *doc);
    doc->count = d[3]; doc->types = calloc(16, sizeof(int));
    for (size_t i = 0; i < doc->count && i < 16 && 4 + i < n; i++) doc->types[i] = d[4 + i];
    return doc;
}
struct tlv_reader { int fed; };
tlv_reader_t tlv_reader_new(const char *encoding) { return encoding ? NULL : calloc(1, sizeof(struct tlv_reader)); }
int tlv_reader_feed(tlv_reader_t r, const char *d, int n, int final) { r->fed += n; return n ? d[0] : final; }
void tlv_reader_free(tlv_reader_t r) { free(r); }
size_t tlv_count(const tlv_doc *d) { return d->count; }
int tlv_last(const tlv_doc *d) { return d->count ? d->types[d->count - 1] : 0; }  /* count > 16 reads past types */
void tlv_free(tlv_doc *d) { free(d->types); free(d); }
void tlv_ctx_init(tlv_ctx *c) { c->depth = 1; }
int tlv_parse_with(tlv_ctx *c, const char *t) { return c->depth == 1 ? (int)strlen(t) : 0; }
int tlv_decode(const void *in, size_t n, char *out, size_t *cap) { if (n > *cap) return -1; memcpy(out, in, n); *cap = n; return 0; }
int tlv_load(const char *path) { return path[0]; }
int tlv_walk(const tlv_byte *d, size_t n, void (*cb)(int)) { for (size_t i = 0; i < n; i++) cb(d[i]); return 0; }
int tlv_name(const char *s, int flags) { return (int)strlen(s) + flags; }
int tlv_split(const char *s, char sep) { return strchr(s, sep) != NULL; }
int tlv_strict(const tlv_byte *d, size_t n) { if (n < 8) abort(); return d[7]; }
"""

SHOP = r"""#!/usr/bin/env python3
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
STRICT = sys.argv[1] == "strict"
S = {}
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def out(self, status, **body):
        raw = json.dumps(body).encode()
        self.send_response(status); self.send_header("Content-Length", str(len(raw)))
        if self.path == "/login": self.send_header("Set-Cookie", "sid=s1; Path=/")
        self.end_headers(); self.wfile.write(raw)
    def do_GET(self): self.out(200, ok=True)
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0); body = json.loads(self.rfile.read(n) or b"{}")
        if self.path == "/login": S["login"] = True; return self.out(200, ok=True)
        if "sid=s1" not in (self.headers.get("Cookie") or ""): return self.out(401, error="login")
        if self.path == "/cart": S["order"] = "ord_77"; return self.out(200, order="ord_77")
        if body.get("order") != S.get("order", ""): return self.out(404, error="order")
        if self.path == "/pay":
            if STRICT and S.get("paid"): return self.out(409, error="paid")
            S["paid"] = True; return self.out(200, paid=True)
        if self.path == "/ship":
            if STRICT and not S.get("paid"): return self.out(402, error="unpaid")
            return self.out(200, shipped=True)
HTTPServer(("127.0.0.1", int(sys.argv[2])), H).serve_forever()
"""
FLOW = {
    "steps": [
        {"name": "login", "method": "POST", "path": "/login"},
        {"name": "cart", "method": "POST", "path": "/cart", "json": {}, "capture": {"order": r'"order": "(\w+)"'}},
        {"name": "pay", "method": "POST", "path": "/pay", "json": {"order": "{order}"}},
        {"name": "ship", "method": "POST", "path": "/ship", "json": {"order": "{order}"}},
    ]
}


class SemanticDiscoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.src = self.root / "src"
        self.src.mkdir()
        self.kernel = ProofKernel(self.root / "kernel")
        self.store = CampaignStore(self.root / "campaign")
        self.store.__enter__()
        self.addCleanup(self.store.__exit__, None, None, None)

    def script_target(self, name: str, code: str, ingress: IngressSpec) -> str:
        source = self.root / f"src-{name}"
        source.mkdir()
        (source / "app.py").write_text(code, encoding="utf-8")
        self.kernel.registry.register(
            TargetSpec(
                spec_id=name,
                kind=TargetKind.GIT_BUILD,
                source_uri=str(source),
                revision="r1",
                ingress=ingress,
                build_command=("install", "-m", "755", "{src}/app.py", "{out}/target"),
                benign_baseline=b"1\n",
            )
        )
        return name

    def library(self) -> dict[str, Any]:
        (self.src / "tlv.h").write_text(LIB_H, encoding="utf-8")
        (self.src / "tlv.c").write_text(LIB_C, encoding="utf-8")
        (self.src / "cli.c").write_text("int main(void) { return 1; }\n", encoding="utf-8")
        return generate_library_targets(self.kernel, self.src, revision="r1", header="tlv.h")

    @unittest.skipUnless(shutil.which("clang"), "clang is required")
    def test_harnesses_cover_understood_functions_and_explain_the_rest(self) -> None:
        result = self.library()
        expected = {"tlv_parse", "tlv_parse_with", "tlv_decode", "tlv_reader_feed", "tlv_reader_new", "tlv_name", "tlv_split"}
        self.assertEqual({r["function"] for r in result["registered"]}, expected, result)
        self.assertNotIn("gzopen", {s["function"] for s in result["skipped"]})
        feed = next(r for r in result["registered"] if r["function"] == "tlv_reader_feed")
        self.assertIn("tlv_reader_new() accepts NULL for encoding", feed["assumptions"])
        reasons = {s["function"]: s["reason"] for s in result["skipped"]}
        self.assertIn("external resource", reasons["tlv_load"])
        self.assertIn("no constructor", reasons["tlv_walk"])
        self.assertIn("trivial input fails", reasons["tlv_strict"])
        self.assertIn("no input bytes", reasons["tlv_free"])
        with self.assertRaises(KernelError):
            generate_library_targets(self.kernel, self.src, revision="r1", header="tlv.h", functions=["nope"])

    @unittest.skipUnless(shutil.which("clang") and sys.platform.startswith("linux"), "clang on Linux is required")
    def test_hunt_finds_a_bug_that_needs_parse_then_read(self) -> None:
        self.library()
        report = run_budgeted_hunt(self.store, self.kernel, ["lib-tlv-tlv_parse"], budget_minutes=0.2, max_rounds=1)
        self.assertEqual(len(report["confirmedVerdicts"]), 1, report)
        self.assertIn("tlv_last", report["confirmedVerdicts"][0]["crashSignature"])
        self.assertEqual(report["confirmedVerdicts"][0]["proofTier"], "harness-only")

    def test_invariants_python_and_javascript(self) -> None:
        views = "".join(
            f"@require_owner\ndef view_{i}(req):\n    log_it(req)\n    delete_record(req.id)\n\n" for i in range(5)
        )
        (self.src / "views.py").write_text(
            views + "def purge(req):\n    log_it(req)\n    delete_record(req.id)\n", encoding="utf-8"
        )
        routes = "".join(
            f"router.post('/a{i}', requireAuth, async (req, res) => {{\n  await wipeTenant(req.body);\n}});\n" for i in range(4)
        )
        (self.src / "routes.js").write_text(
            routes + "// requireAuth, in a comment does not count\nrouter.post('/b', async (req, res) => {\n  await wipeTenant(req.body);\n});\n",
            encoding="utf-8",
        )
        result = mine_invariants(self.store, self.src)
        found = {(lead["filePath"], lead["startLine"], lead["summary"].split(" runs")[0]) for lead in result["leads"]}
        self.assertEqual(found, {("views.py", 28, "require_owner()"), ("routes.js", 15, "requireAuth()")}, result)
        self.assertEqual(len(list_nodes(self.store.conn, kind="lead")), 2)

    def test_invariants_ignored_results_in_c(self) -> None:
        good = "".join(f"int f{i}(int a) {{\n    if (drop_root(a) != 0) return -1;\n    return work{i}(a);\n}}\n" for i in range(5))
        (self.src / "a.c").write_text(good + "int bad(int a) {\n    drop_root(a);\n    return 0;\n}\n", encoding="utf-8")
        leads = mine_invariants(self.store, self.src)["leads"]
        self.assertEqual([(le["ruleId"], le["function"], le["startLine"]) for le in leads], [("ignored-result", "bad", 22)])

    def test_consistent_code_yields_no_leads(self) -> None:
        body = "".join(f"def v{i}(r):\n    check(r)\n    drop(r)\n" for i in range(8))
        (self.src / "a.py").write_text(body, encoding="utf-8")
        self.assertEqual(mine_invariants(self.store, self.src)["leads"], [])

    def test_differential_finds_a_parser_disagreement(self) -> None:
        head = "#!/usr/bin/env python3\nimport sys, re\nt = sys.stdin.buffer.read().decode('latin1').strip()\n"
        strict = head + "if not re.fullmatch(r'[0-9]{1,9}', t): sys.exit(1)\nprint(int(t))\n"
        loose = head + "m = re.match(r'[0-9]{1,9}', t)\nif not m: sys.exit(1)\nprint(int(m.group(0)))\n"
        octal = head + "if not re.fullmatch(r'[0-9]{1,9}', t): sys.exit(1)\nprint(int(t, 8) if re.fullmatch('0[0-7]+', t) else int(t))\n"
        stdin = IngressSpec(kind="stdin")
        a, b = self.script_target("strict", strict, stdin), self.script_target("loose", loose, stdin)
        c, twin = self.script_target("octal", octal, stdin), self.script_target("twin", strict, stdin)
        report = run_differential(self.store, self.kernel, [a, b], seconds=6)
        self.assertIn("status:reject/accept", [d["class"] for d in report["disagreements"]], report)
        self.assertLessEqual(report["disagreements"][0]["bytes"], 3)
        report = run_differential(self.store, self.kernel, [a, c], seconds=16)
        witness = bytes.fromhex(report["disagreements"][0]["witnessHex"]).decode("latin1").strip()
        self.assertNotEqual(int(witness), int(witness, 8))
        self.assertEqual(run_differential(self.store, self.kernel, [a, twin], seconds=4)["disagreements"], [])

    def disagree(self, one: str, other: str, sample: bytes) -> None:
        head = "#!/usr/bin/env python3\nimport sys, json, unicodedata\nraw = sys.stdin.buffer.read()\ntry:\n    print({})\nexcept Exception:\n    sys.exit(1)\n"
        names = [self.script_target(name, head.replace("{}", body), IngressSpec(kind="stdin")) for name, body in (("one", one), ("other", other), ("twin", one))]
        report = run_differential(self.store, self.kernel, names[:2], seconds=5, seeds=[sample])
        self.assertTrue(report["disagreements"], report)
        self.assertEqual(run_differential(self.store, self.kernel, names[::2], seconds=3, seeds=[sample])["disagreements"], [])

    def test_differential_sends_the_same_json_key_twice(self) -> None:
        first = "dict(reversed(json.loads(raw, object_pairs_hook=list)))['role']"
        self.disagree("json.loads(raw)['role']", first, b'{"role":"user"}')

    def test_differential_sends_numbers_a_float_cannot_hold(self) -> None:
        self.disagree("int(json.loads(raw)['id'])", "int(json.loads(raw, parse_int=float)['id'])", b'{"id":7}')

    def test_differential_sends_look_alike_letters(self) -> None:
        folded = "unicodedata.normalize('NFKC', raw.decode()).strip().lower() == 'admin'"
        self.disagree("raw.decode().strip().lower() == 'admin'", folded, b"admin")

    def test_a_harmless_difference_does_not_hide_another_field(self) -> None:
        body = "json.dumps({'role': str(json.loads(raw).get('role'))[:5], 'id': json.loads(raw).get('id')})"
        lossy = "json.dumps((lambda d: {'role': str(d.get('role'))[:5], 'id': d.get('id')})(json.loads(raw, parse_int=lambda s: int(float(s)), object_pairs_hook=lambda p: dict(reversed(p)))))"
        head = "#!/usr/bin/env python3\nimport sys, json\nraw = sys.stdin.buffer.read()\ntry:\n    print({})\nexcept Exception:\n    sys.exit(1)\n"
        names = [self.script_target(name, head.replace("{}", code, 1), IngressSpec(kind="stdin")) for name, code in (("one", body), ("other", lossy))]
        report = run_differential(self.store, self.kernel, names, seconds=6, seeds=[b'{"role":"user","id":7}'])
        classes = [d["class"] for d in report["disagreements"]]
        self.assertTrue(any(c.startswith("output:role:") for c in classes), classes)
        self.assertTrue(any(c.startswith("output:id:") for c in classes), classes)
        self.assertTrue(classes[0].startswith("output:role:"), classes)
        self.assertFalse([c for c in classes if "," in c], "a combination of reported fields is a repeat")

    def test_names_of_differences(self) -> None:
        for one, two, expected in (
            ('{"role":"user"}', '{"role":"admin"}', {"role:text"}),
            ('{"id":1,"a":{"b":[true]}}', '{"id":2,"a":{"b":[false]}}', {"id:number", "a.b[]:yes-no"}),
            ('{"id":9007199254740993}', '{"id":9007199254740992}', {"id:precision"}),
            ('{"id":"1"}', '{"id":1}', {"id:type"}),
            ('{"x9":1}', "{}", {"*:missing"}),
            ('{"a":1}', '{"a": 1}', {"value:format"}),
            ("role=user uid=1000", "role=user uid=0", {"uid:number"}),
            ("role user", "role user admin", {"user:missing"}),
            ("name İ", "name i̇", {"name:case"}),
            ("ok", "ok", set()),
            ("12", "10", {"value:number"}),
        ):
            with self.subTest(one=one, two=two):
                self.assertEqual(differing_parts(one, two, lambda name: name != "x9"), expected)

    def test_odd_forms(self) -> None:
        forms = set(odd_variants(b'{"role":"user","id":7}'))
        for expected in ('{"role":"user","role":"krineon","id":7}', '{"role":"user","id":7,"ID":0}', '{"role":"user","id":9007199254740993}', '{"role":"user","id":NaN}'):
            self.assertIn(expected.encode(), forms)
        self.assertIn("adm\u0131n".encode(), set(odd_variants(b"admin")))
        self.assertIn(b"/a%2fb", set(odd_variants(b"/a/b")))
        self.assertIn(b"A: 1\nA: 1\nB: 2", set(odd_variants(b"A: 1\nB: 2")))
        for plain in (b"", b"\xff\xfe", b"9" * 9000):
            self.assertNotIn(plain, set(odd_variants(plain)))
        inputs = [b"1"]
        odd = OddForms(inputs)
        self.assertLess(len(odd.take(1000)), 1000)
        self.assertEqual(odd.take(5), [])
        inputs.append(b"2")
        self.assertEqual(len(odd.take(5)), 5)

    def test_flow_reports_unenforced_payment(self) -> None:
        shop = self.script_target("shop", SHOP, IngressSpec(kind="http-server", argv=("lax", "{port}")))
        report = explore_flow(self.store, self.kernel, shop, FLOW)
        self.assertEqual(report["enforcedSteps"], ["login", "cart"], report)
        summaries = {f["summary"] for f in report["findings"]}
        self.assertIn("ship succeeds without: pay", summaries)
        self.assertIn("pay succeeds twice in one flow", summaries)

    def test_flow_enforced_server_has_no_skippable_steps(self) -> None:
        shop = self.script_target("shop", SHOP, IngressSpec(kind="http-server", argv=("strict", "{port}")))
        report = explore_flow(self.store, self.kernel, shop, FLOW)
        self.assertEqual(report["enforcedSteps"], ["login", "cart", "pay"], report)
        self.assertEqual([f for f in report["findings"] if f["ruleId"] != "step-repeatable"], [], report)
        self.assertNotIn("pay succeeds twice in one flow", {f["summary"] for f in report["findings"]})

    def test_cli_round_trip(self) -> None:
        cli = [sys.executable, str(PROJECT / "scripts" / "krineon"), "--campaign", str(self.root / "c2"), "--compact"]
        (self.src / "a.py").write_text("def a():\n    pass\n", encoding="utf-8")
        run = subprocess.run([*cli, "mine-invariants", "--source", str(self.src)], capture_output=True, text=True, check=False)
        self.assertEqual(json.loads(run.stdout)["functionsAnalyzed"], 1, run.stderr)
        if shutil.which("clang"):
            (self.src / "tlv.h").write_text(LIB_H, encoding="utf-8")
            (self.src / "tlv.c").write_text(LIB_C, encoding="utf-8")
            args = ["harness", "--source", str(self.src), "--revision", "r1", "--header", "tlv.h", "--function", "tlv_parse"]
            run = subprocess.run([*cli, *args], capture_output=True, text=True, check=False)
            self.assertEqual(json.loads(run.stdout)["registered"][0]["specId"], "lib-tlv-tlv_parse", run.stderr)


if __name__ == "__main__":
    unittest.main()
