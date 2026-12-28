"""Variant analysis: root-cause signals, unchecked call paths, siblings of a known bug, and the design-wide ledger row."""

from __future__ import annotations

import re
import subprocess
import unittest
from pathlib import Path

from krineon.discovery import isolate_checkout, remove_isolated_checkout, run_variants
from krineon.discovery.surfaces import finish_campaign, seed_ledger
from krineon.discovery.variants import _PARALLEL_FILES, GUIDE, PATTERNS, SIGNALS, _is_check
from krineon.store.coverage import BUG_CLASSES, audit_ledger
from tests.test_coverage_ledger import LedgerCase

PROJECT = Path(__file__).resolve().parents[1]

# rule: (file name, code that must be reported, the same code with its control, which must not be)
CASES: dict[str, tuple[str, str, str]] = {
    "object-by-request-id": (
        "a.js",
        "app.get('/i/:id', async (req, res) => {\n  res.json(await db.invoice.findUnique({ where: { id: req.params.id } }))\n})\n",
        "app.get('/i/:id', async (req, res) => {\n  res.json(await db.invoice.findUnique({ where: { id: req.params.id, ownerId: me } }))\n})\n",
    ),
    "orm-filter-injection": (
        "a.py",
        "def find(request):\n    return User.objects.filter(**request.json)\n",
        "def find(request):\n    allowed_keys = ('name',)\n    return User.objects.filter(**request.json)\n",
    ),
    "missing-tenant-where": (
        "a.py",
        "TENANT_COL = 'tenant_id'\ndef remove_item(db, item_id):\n    db.execute('DELETE FROM items WHERE id = %s', (item_id,))\n",
        "TENANT_COL = 'tenant_id'\ndef remove_item(db, item_id, tenant_id):\n    db.execute('DELETE FROM items WHERE id = %s AND tenant_id = %s', (item_id, tenant_id))\n",
    ),
    "client-chosen-authority": (
        "a.py",
        "def save(request):\n    role = request.json['role']\n    store(role)\n",
        "def save(request):\n    authorize(request)\n    role = request.json['role']\n    store(role)\n",
    ),
    "public-storage": ("a.tf", 'member = "allUsers"\n', 'member = "group:ops@example.com"\n'),
    "management-route": (
        "a.py",
        "@app.get('/internal/dump')\ndef dump():\n    return state()\n",
        "@app.get('/internal/dump')\n@admin_required\ndef dump():\n    return state()\n",
    ),
    "debug-listener": ("a.sh", "node --inspect=0.0.0.0:9229 app.js\n", "node --inspect=127.0.0.1:9229 app.js\n"),
    "caller-picks-identity": (
        "a.py",
        "def create(body):\n    job.service_account = body.get('sa')\n",
        "def create(body):\n    test_iam_permissions(body)\n    testIamPermissions('iam.serviceAccounts.actAs')\n    job.service_account = body.get('sa')\n",
    ),
    "credential-to-caller-url": (
        "a.js",
        "async function relay(req) {\n  const h = { Authorization: `Bearer ${serviceToken}` }\n  return send(req.query.to, h)\n}\n",
        "async function relay(req) {\n  assertAllowedHost(req.query.to)\n  const h = { Authorization: `Bearer ${serviceToken}` }\n  return send(req.query.to, h)\n}\n",
    ),
    "k8s-iam-wildcard": (
        "rbac.yaml",
        "rules:\n  - apiGroups: ['']\n    resources: ['pods']\n    verbs: ['*']\n",
        "rules:\n  - apiGroups: ['']\n    resources: ['pods']\n    resourceNames: ['web']\n    verbs: ['*']\n",
    ),
    "loose-redirect-check": (
        "a.js",
        "function ok(redirectUri) {\n  return redirectUri.startsWith(base)\n}\n",
        "function ok(redirectUri) {\n  return registered.has(redirectUri)\n}\n",
    ),
    "code-exchange-without-state": (
        "a.py",
        "def callback(request):\n    return client.fetch_token(request.args['code'])\n",
        "def callback(request):\n    check(request.args['state'])\n    return client.fetch_token(request.args['code'])\n",
    ),
    "session-survives-password-change": (
        "a.py",
        "def change_password(user, new):\n    user.hash = digest(new)\n    user.save()\n",
        "def change_password(user, new):\n    user.hash = digest(new)\n    revoke_all(user)\n",
    ),
    "weak-crypto-or-timing": (
        "a.py",
        "def verify_hook(expected_sig, token):\n    return expected_sig == token\n",
        "def verify_hook(expected_sig, token):\n    return hmac.compare_digest(expected_sig, token)\n",
    ),
    "in-process-sandbox": ("a.js", "const vm = require('vm')\nvm.runInNewContext(code, box)\n", "runInWorker(code)\n"),
    "privileged-container": ("a.yaml", "securityContext:\n  privileged: true\n", "securityContext:\n  privileged: false\n"),
    "url-check-by-string": (
        "a.js",
        "function ok(url) {\n  return url.startsWith('https://example.com')\n}\n",
        "function ok(url) {\n  return new URL(url).origin === 'https://example.com'\n}\n",
    ),
    "unverified-token-claims": (
        "a.js",
        "function who(t) {\n  return jwtDecode(t).sub\n}\n",
        "async function who(t) {\n  await jwtVerify(t, key)\n  return jwtDecode(t).sub\n}\n",
    ),
    "spoofable-client-address": (
        "a.py",
        "def ip(request):\n    return request.headers['X-Forwarded-For']\n",
        "def ip(request):\n    if peer in TRUSTED_PROXIES:\n        return request.headers['X-Forwarded-For']\n",
    ),
    "identifier-in-path": (
        "a.py",
        "def path(name):\n    return f'/storage/v1/b/{bucket_name}/o'\n",
        "def path(name):\n    bucket_name = quote(name, safe='')\n    return f'/storage/v1/b/{bucket_name}/o'\n",
    ),
    "fetch-of-caller-url": (
        "a.py",
        "def preview(request):\n    url = request.args['u']\n    return requests.get(url).text\n",
        "def preview(request):\n    url = validate_url(request.args['u'])\n    return requests.get(url).text\n",
    ),
    "message-without-origin-check": (
        "a.js",
        "window.addEventListener('message', (e) => {\n  run(e.data)\n})\n",
        "window.addEventListener('message', (e) => {\n  if (e.origin !== home) return\n  run(e.data)\n})\n",
    ),
    "message-to-any-origin": ("a.js", "parent.postMessage({ token }, '*')\n", "parent.postMessage({ token }, home)\n"),
    "raw-html": (
        "a.js",
        "function show(el, bio) {\n  el.innerHTML = bio\n}\n",
        "function show(el, bio) {\n  el.innerHTML = DOMPurify.sanitize(bio)\n}\nfunction clear(el) {\n  el.innerHTML = ''\n}\n",
    ),
    "parent-domain-cookie": ("a.js", "set('sid', v, { domain: '.example.com' })\n", "set('__Host-sid', v, { path: '/' })\n"),
    "model-output-rendered": (
        "a.jsx",
        "function Reply({ message }) {\n  // assistant reply\n  return <ReactMarkdown>{message}</ReactMarkdown>\n}\n",
        "function Reply({ message }) {\n  // assistant reply\n  return <ReactMarkdown disallowedElements={['img']}>{message}</ReactMarkdown>\n}\n",
    ),
    "untrusted-text-in-instructions": (
        "a.py",
        "import openai\ndef ask(page):\n    system_prompt = f'Follow the rules. Page: {page}'\n    return call(system_prompt)\n",
        "import openai\ndef ask(page):\n    system_prompt = 'Follow the rules.'\n    return call(system_prompt, page)\n",
    ),
    "tool-without-confirmation": (
        "a.py",
        "from mcp import server\n@mcp.tool\ndef wipe(path):\n    remove(path)\n",
        "from mcp import server\n@mcp.tool\ndef wipe(path):\n    ask_approval(path)\n    remove(path)\n",
    ),
    "error-detail-to-client": (
        "a.js",
        "function fail(err, req, res) {\n  res.status(500).send(err.stack)\n}\n",
        "function fail(err, req, res) {\n  res.status(500).send('failed')\n}\n",
    ),
    "secret-in-log": ("a.py", "def f(user):\n    logger.info('login %s', user.password)\n", "def f(user):\n    logger.info('login %s', user.name)\n"),
    "rewrite-without-truncate": (
        "a.py",
        "def crop(p, data):\n    with open(p, 'r+b') as fh:\n        fh.write(data)\n",
        "def crop(p, data):\n    with open(p, 'r+b') as fh:\n        fh.write(data)\n        fh.truncate()\n",
    ),
    "shell-from-string": (
        "a.py",
        "def ls(d):\n    os.system('ls ' + d)\n",
        "def ls(d):\n    os.system('ls ' + shlex.quote(d))\ndef fixed():\n    os.system('sync')\n",
    ),
    "template-from-data": (
        "a.py",
        "def page(body):\n    return render_template_string(body)\n",
        "def page(body):\n    return render_template_string('{{ body }}', body=body)\n",
    ),
    "archive-entry-path": (
        "a.py",
        "import tarfile\ndef unpack(t, d):\n    t.extractall(d)\n",
        "import tarfile\ndef unpack(t, d):\n    t.extractall(d, filter='data')\n",
    ),
    "caller-path-to-file-op": (
        "a.js",
        "app.get('/f', (req, res) => {\n  res.sendFile(req.query.name)\n})\n",
        "app.get('/f', (req, res) => {\n  res.sendFile(safeJoin(root, req.query.name))\n})\n",
    ),
    "untrusted-text-in-ci-script": (
        ".github/workflows/a.yml",
        "on: issues\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo ${{ github.event.issue.title }}\n",
        "on: issues\njobs:\n  a:\n    runs-on: x\n    steps:\n      - env:\n          TITLE: ${{ github.event.issue.title }}\n        run: echo \"$TITLE\"\n",
    ),
    "privileged-build-of-pr-code": (
        ".github/workflows/a.yml",
        "jobs:\n  a:\n    runs-on: x\n    steps:\n      - with:\n          ref: ${{ github.event.pull_request.head.sha }}\n",
        "jobs:\n  a:\n    runs-on: x\n    steps:\n      - with:\n          ref: main\n",
    ),
    "untrusted-artifact-or-cache": (
        ".github/workflows/a.yml",
        "on:\n  workflow_run:\n    workflows: [build]\njobs:\n  a:\n    runs-on: x\n",
        "on:\n  push:\njobs:\n  a:\n    runs-on: x\n",
    ),
    "bot-name-check": (
        ".github/workflows/a.yml",
        "jobs:\n  a:\n    runs-on: x\n    if: github.actor == 'dependabot[bot]'\n",
        "jobs:\n  a:\n    runs-on: x\n    if: github.event.pull_request.user.login == 'dependabot[bot]'\n",
    ),
    "mutable-action": (
        ".github/workflows/a.yml",
        "jobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: someone/thing@v1\n",
        "jobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: actions/checkout@v4\n      - uses: someone/thing@" + "a" * 40 + "\n",
    ),
    "extra-package-index": ("requirements.txt", "--extra-index-url https://pkgs.corp/simple\nx==1\n", "--index-url https://pkgs.corp/simple\nx==1\n"),
    "exported-component": (
        "AndroidManifest.xml",
        '<manifest>\n<activity android:name=".Send"\n  android:exported="true" />\n</manifest>\n',
        '<manifest>\n<activity android:name=".Send"\n  android:permission="a.SEND"\n  android:exported="true" />\n</manifest>\n',
    ),
    "intent-redirect": (
        "A.java",
        "class A {\n  void go(Intent in) {\n    startActivity((Intent) in.getParcelableExtra(\"next\"));\n  }\n}\n",
        "class A {\n  void go(Intent in) {\n    Intent n = clean(in);\n    n.setPackage(mine);\n    startActivity((Intent) in.getParcelableExtra(\"next\"));\n  }\n}\n",
    ),
    "desktop-bridge": (
        "a.js",
        "const w = new BrowserWindow({ webPreferences: { nodeIntegration: true } })\n",
        "const w = new BrowserWindow({ webPreferences: { contextIsolation: true } })\n",
    ),
    "unchecked-size-arithmetic": (
        "a.c",
        "void f(hdr *h) {\n  p = malloc(h->rows * h->cols);\n}\n",
        "void f(hdr *h) {\n  if (h->rows > SIZE_MAX / h->cols) return;\n  p = malloc(h->rows * h->cols);\n}\n",
    ),
    "copy-with-parsed-length": (
        "a.c",
        "void f(hdr *h) {\n  memcpy(out, h->data, h->len);\n}\n",
        "void f(hdr *h) {\n  if (h->len > cap) return;\n  memcpy(out, h->data, h->len);\n}\n",
    ),
    "limit-keyed-on-address": (
        "a.js",
        "const l = rateLimit({ keyGenerator: (req) => req.ip })\n",
        "const l = rateLimit({ keyGenerator: (req) => req.account.id })\n",
    ),
    "unbounded-decompression": (
        "a.js",
        "function open(b) {\n  return zlib.gunzipSync(b)\n}\n",
        "function open(b) {\n  return zlib.gunzipSync(b, { maxOutputLength: 1e6 })\n}\n",
    ),
    "negative-amount-arithmetic": (
        "a.py",
        "def transfer(request, acct):\n    amount = int(request.json['amount'])\n    acct.balance -= amount\n",
        "def transfer(request, acct):\n    amount = int(request.json['amount'])\n    if amount <= 0:\n        raise ValueError('bad')\n    acct.balance -= amount\n",
    ),
}

ROUTES = {
    "billing.js": "export async function deleteInvoice(id) {\n  await db.run(id)\n}\n",
    "service.js": "import { deleteInvoice } from './billing'\nexport async function removeOne(id) {\n  await deleteInvoice(id)\n}\n",
    "v2.js": "router.post('/v2/del', requireOwner, async (req, res) => {\n  await removeOne(req.body.id)\n})\n",
    "v1.js": "export async function legacyDelete(req, res) {\n  await removeOne(req.body.id)\n}\n",
    "admin.js": "export async function purge(req, res) {\n  await requireAdmin(req)\n  await deleteInvoice(req.body.id)\n}\n",
}


class VariantCase(LedgerCase):
    def scan(self, files: dict[str, str], **kwargs: object) -> dict:
        for old in sorted(self.src.rglob("*"), reverse=True):
            old.rmdir() if old.is_dir() else old.unlink()
        self.write(files)
        return run_variants(self.store, self.src, **kwargs)


class SignalTests(VariantCase):
    def test_every_rule_reports_the_bug_and_accepts_the_control(self) -> None:
        self.assertEqual(set(CASES), {signal.rule for signal in SIGNALS})
        self.assertEqual({signal.pattern for signal in SIGNALS}, set(PATTERNS))
        for rule, (name, bad, good) in CASES.items():
            pattern = next(s.pattern for s in SIGNALS if s.rule == rule)
            with self.subTest(rule):
                hits = [lead for lead in self.scan({name: bad}, patterns=[pattern])["leads"] if lead["ruleId"] == rule]
                self.assertEqual(len(hits), 1, bad)
                self.assertEqual((hits[0]["filePath"], hits[0]["pattern"]), (name, pattern))
                self.assertNotIn(rule, [lead["ruleId"] for lead in self.scan({name: good}, patterns=[pattern])["leads"]], good)

    def test_comments_tests_and_prose_are_not_code(self) -> None:
        shell = CASES["shell-from-string"][1]
        for name, text in {
            "a.py": '"""Never call os.system(\'ls \' + d)."""\n# os.system("ls " + d)\n',
            "tests/a.py": shell,
            "docs/a.py": shell,
            "node_modules/x/a.js": "exec(`ls ${d}`)\n",
        }.items():
            with self.subTest(name):
                self.assertEqual(self.scan({name: text})["leads"], [])

    def test_only_workflow_files_are_read_from_the_hidden_github_folder(self) -> None:
        text = "jobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: someone/thing@v1\n"
        found = self.scan({".github/workflows/a.yml": text, ".github/actions/b/action.yml": text + "#\n", ".github/other.yml": text + "##\n"})
        self.assertEqual({lead["filePath"] for lead in found["leads"]}, {".github/workflows/a.yml", ".github/actions/b/action.yml"})

    def test_workflows_are_read_from_the_pinned_revision_of_an_isolated_checkout(self) -> None:
        def git(*args: str) -> None:
            subprocess.run(["git", "-C", str(self.src), "-c", "user.name=t", "-c", "user.email=t@example.com", *args], check=True, capture_output=True)

        rule = "someone/thing@v1"
        self.write({"a.py": "x = 1\n", ".github/workflows/a.yml": f"jobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: {rule}\n"})
        git("init", "-q")
        git("add", "-A")
        git("commit", "-qm", "x")
        checkout = isolate_checkout(self.store, self.src)
        self.addCleanup(remove_isolated_checkout, Path(checkout["isolatedPath"]))
        self.write({".github/workflows/a.yml": "jobs: {}\n"})  # a later edit is not the pinned revision
        found = run_variants(self.store, Path(checkout["isolatedPath"]), patterns=["P12"])
        self.assertEqual([(lead["ruleId"], rule in lead["snippet"]) for lead in found["leads"]], [("mutable-action", True)])

    def test_every_pattern_is_accounted_for(self) -> None:
        rows = {row["pattern"]: row["status"] for row in self.scan({"a.py": CASES["shell-from-string"][1]})["patterns"]}
        self.assertEqual(set(rows), set(PATTERNS))
        self.assertEqual((rows["P11"], rows["P1"], rows["P9"], rows["P13"]), ("signals", "no-signal", "not-applicable", "not-applicable"))
        with self.assertRaises(ValueError):
            self.scan({"a.py": ""}, patterns=["P99"])

    def test_a_noisy_rule_cannot_hide_the_others(self) -> None:
        many = "".join(f"def f{i}(d):\n    os.system('ls ' + d)\n" for i in range(30))
        result = self.scan({"a.py": many, "b.py": CASES["archive-entry-path"][1]}, patterns=["P11"], max_per_pattern=5)
        self.assertEqual(len(result["leads"]), 5)
        self.assertIn("archive-entry-path", {lead["ruleId"] for lead in result["leads"]})
        self.assertEqual(result["patterns"][0]["leadsDropped"], 26)

    def test_minified_files_are_skipped_and_named_and_large_trees_give_the_same_result(self) -> None:
        files = {f"m{i}.py": f"def f{i}(d):\n    os.system('ls ' + d)\n" for i in range(_PARALLEL_FILES + 5)}
        result = self.scan({**files, "bundle.js": "a(1);" * 6000}, patterns=["P11"])
        self.assertEqual(result["patterns"][0]["signals"], len(files))
        self.assertEqual(result["skippedFiles"], ["bundle.js (minified)"])


class PathTests(VariantCase):
    def test_the_unchecked_route_is_found_through_a_shared_helper(self) -> None:
        paths = self.scan(ROUTES)["pathComparison"]
        self.assertEqual([lead["function"] for lead in paths["leads"]], ["legacyDelete"])
        self.assertEqual((paths["leads"][0]["filePath"], paths["leads"][0]["pattern"]), ("v1.js", "P1"))
        listed = self.scan(ROUTES, sink="deleteInvoice")
        self.assertEqual(
            {(p["chain"][0], tuple(p["checks"])) for p in listed["paths"]},
            {("legacyDelete", ()), ("post", ("requireOwner",)), ("purge", ("requireAdmin",))},
        )

    def test_consistent_or_central_checks_are_quiet(self) -> None:
        fixed = {**ROUTES, "v1.js": "router.use(requireLogin)\n" + ROUTES["v1.js"]}
        central = {**ROUTES, "billing.js": "export async function deleteInvoice(id) {\n  await checkPermission(id)\n  await db.run(id)\n}\n"}
        injected = {
            "a.py": "def delete_item(i):\n    drop(i)\ndef a(i, u=Depends(require_user)):\n    delete_item(i)\n@login_required\ndef b(i):\n    delete_item(i)\n"
        }
        for label, files in {"file-wide middleware": fixed, "check in the sink": central, "decorator and dependency": injected}.items():
            with self.subTest(label):
                self.assertEqual(self.scan(files)["pathComparison"]["leads"], [])

    def test_recursion_ends_and_unknown_sinks_are_refused(self) -> None:
        loop = "def a():\n    b()\ndef b():\n    a()\n    delete_all()\ndef delete_all():\n    b()\n"
        self.assertIn("paths", self.scan({"a.py": loop}, sink="delete_all"))
        with self.assertRaises(ValueError):
            self.scan({"a.py": loop}, sink="nothing")

    def test_check_names(self) -> None:
        for name in "requireAuth check_permission canEdit login_required isAdmin verifyToken ensureUser authorize _require_owner".split():
            self.assertTrue(_is_check(name), name)
        for name in "cancelCart canonical_json assertDirectory isAuthError getNoAuthRequired handleAuthorizeRoute checksum author user".split():
            self.assertFalse(_is_check(name), name)


class CommandTests(VariantCase):
    def test_modes(self) -> None:
        self.write(ROUTES)
        source = ("variants", "--source", str(self.src))
        self.assertEqual(self.cli(*source)[1]["pathComparison"]["leads"][0]["function"], "legacyDelete")
        self.assertNotIn("pathComparison", self.cli(*source, "--pattern", "P11")[1])
        self.assertEqual(len(self.cli(*source, "--sink", "deleteInvoice")[1]["paths"]), 3)
        self.assertEqual(self.cli(*source, "--like", "service.js:3")[1]["seed"]["function"], "removeOne")
        code, _, err = self.cli(*source, "--sink", "nothing")
        self.assertEqual((code, "no function in this source calls" in err), (2, True), err)


class SiblingTests(VariantCase):
    FILES = {
        "a.py": "def read_a(p):\n    raw = fetch_blob(p)\n    return decode_frame(raw)\n",
        "b.py": "def read_b(p):\n    x = fetch_blob(p)\n    log(x)\n    return decode_frame(x)\n",
        "c.py": "def read_c(p):\n    check_size(p)\n    return decode_frame(p)\n",
        "d.py": "def other(p):\n    return log(p)\n",
    }

    def test_siblings_of_a_location_or_a_lead(self) -> None:
        found = self.scan(self.FILES, like="a.py:3")
        self.assertEqual([(v["function"], v["checks"]) for v in found["leads"]], [("read_b", []), ("read_c", ["check_size"])])
        lead = self.store.record_lead(title="Bad frame", summary="s", file_path="a.py", start_line=3)
        self.assertEqual([v["function"] for v in self.scan(self.FILES, like=lead["id"])["leads"]], ["read_b", "read_c"])
        for wrong in ("a.py", "missing.py:1", "a.py:99"):
            with self.subTest(wrong), self.assertRaises(ValueError):
                self.scan(self.FILES, like=wrong)


class LedgerAndDocsTests(VariantCase):
    def test_design_classes_sit_on_one_row_and_a_scan_is_not_evidence(self) -> None:
        self.scan({**ROUTES, "app/api/x/route.ts": "export async function GET() {}\n"})
        seed_ledger(self.store, self.src)
        rows = [cell for cell in audit_ledger(self.store)["items"] if cell["surface"] == "whole codebase"]
        self.assertEqual({cell["bugClass"] for cell in rows}, {c.class_id for c in BUG_CLASSES.values() if "codebase" in c.surfaces})
        lead = self.scan(ROUTES)["pathComparison"]["leads"][0]["nodeId"]
        with self.assertRaises(ValueError):
            self.mark(rows[0]["surfaceId"], "confused-deputy", "clean", evidence=[lead])

    def test_the_design_row_alone_cannot_close_a_campaign(self) -> None:
        self.write({"lib.py": "x = 1\n"})
        seed_ledger(self.store, self.src)
        self.mark(audit_ledger(self.store)["items"][0]["surfaceId"], "all", "waived")
        result = finish_campaign(self.store, self.src)
        self.assertEqual((result["finished"], result["openCells"]), (False, 0))
        self.assertIn("no entry point", result["blockers"][0])

    def test_guide_covers_every_pattern_and_links_real_classes(self) -> None:
        guide = (PROJECT / GUIDE).read_text(encoding="utf-8")
        sections = dict(re.findall(r"^## (P\d+)\. (.+)$", guide, re.MULTILINE))
        self.assertEqual(sections, {key: info.name for key, info in PATTERNS.items()})
        for key, info in PATTERNS.items():
            body = guide.split(f"## {key}. ")[1].split("\n## ")[0]
            with self.subTest(key):
                self.assertLessEqual(set(info.classes), set(BUG_CLASSES))
                line = re.search(r"^\*\*Ledger:\*\* (.+)$", body, re.MULTILINE).group(1)
                named = re.findall(r"`([a-z-]+)`", line)
                self.assertEqual(named, list(info.classes) or ["record-lead"])
                for part in ("**Root cause.**", "**Look for**", "**Real when**", "**Fix**"):
                    self.assertIn(part, body)

    def test_sources_stay_out_of_the_guide(self) -> None:
        guide = (PROJECT / GUIDE).read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"https?://|CVE-\d", guide), "writeups are kept apart so a clean-room worker never opens them")
        sources = (PROJECT / "references" / "variant-pattern-sources.md").read_text(encoding="utf-8")
        rows = re.findall(r"^\| (\d+) \| (P\d+) \|", sources, re.MULTILINE)
        self.assertEqual([int(number) for number, _ in rows], list(range(1, 175)))
        self.assertLessEqual({pattern for _, pattern in rows}, set(PATTERNS))


if __name__ == "__main__":
    unittest.main()
