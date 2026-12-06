from __future__ import annotations

import json
import hashlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "scripts"))

from framework_analysis_pipeline import build_relations, lex_javascript, manifest_facts, scan_javascript
from build_provenance import SANITIZER_CONFIG, parser as provenance_parser
from chrome_v8_harness import BUILD_ROLES
from reality_evidence import evaluate_assertion
from state_machine_inventory import discover_state_machines
from workerd_lifetime_analysis import analyze_file
from workerd_lifetime_oracle import evaluate as evaluate_lifetime
from web_js_api_extract import extract
from z3_boundary_solver import custom_smt, parse_model


def allocation(address: int) -> dict[str, object]:
    return {
        "address": hex(address),
        "size": 64,
        "allocationId": "canary-object",
        "generation": 1,
        "allocationStackSha256": "a" * 64,
    }


def test_state_inventory_tracks_non_state_named_field_and_dominating_guard() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        (root / "machine.cc").write_text(
            "enum class Flavor { Cold, Hot };\n"
            "struct Engine {\n"
            "  Flavor cursor;\n"
            "  void start() { if (ready) cursor = Flavor::Hot; }\n"
            "  void reset() { cursor = Flavor::Cold; }\n"
            "};\n",
            encoding="utf-8",
        )
        record = discover_state_machines(root, revision="fixture")
        candidate = next(
            row for row in record["candidates"] if row.get("symbol") == "Engine::cursor"
        )
        assert candidate["astProvider"] == "tree-sitter-language-pack"
        assert candidate["stateMutatingMethods"] == ["start", "reset"]
        assert candidate["dominatingGuards"][0]["astNode"] == "if_statement"
        assert set(candidate["observedStateTokens"]) == {"Cold", "Hot"}
        assert candidate["source"]["path"] == "machine.cc"
        assert len(candidate["source"]["sha256"]) == 64
        assert candidate["harnessSynthesis"]["preferredKind"] == "state-sequence"
        assert record["astFilesScanned"] == 1


def test_workerd_bounded_call_graph_finds_transitive_v8_reentry() -> None:
    values = analyze_file(
        Path("fixture.cc"),
        "void deep() { v8::Function::Call(); }\n"
        "void helper() { deep(); }\n"
        "void borrowValue() { auto ptr = owner.get(); helper(); consume(ptr); }\n",
    )
    candidate = next(row for row in values if row["family"] == "borrowed-pointer-js-reentry")
    assert candidate["analysis"]["callPath"] == ["borrowValue", "helper", "deep"]
    assert candidate["analysis"]["maxTraversalDepth"] == 6


def test_workerd_models_promise_captures_and_owned_transfers() -> None:
    values = analyze_file(
        Path("fixture.cc"),
        "void schedule() { kj::Own<Foo> owner; "
        "promise.then([this, owner = kj::mv(owner)]() { use(owner); }); }\n",
    )
    assert {"async-continuation-capture", "async-ownership-transfer"}.issubset(
        {value["family"] for value in values}
    )
    assessments = evaluate_lifetime(
        [
            {"event": "promise-suspend", "continuation": "cb", "owner": "request", "generation": 1, "traceLine": 1},
            {"event": "owner-release-or-generation", "object": "request", "released": True, "traceLine": 2},
            {"event": "continuation-enter", "continuation": "cb", "traceLine": 3},
        ]
    )
    assert any(
        row["family"] == "async-continuation-capture"
        for row in assessments["confirmedDisagreements"]
    )


def test_tree_sitter_javascript_tokens_carry_real_scope_and_control_ancestry() -> None:
    tokens = lex_javascript(
        "// apiClient.post('/comment-only')\n"
        "export async function invoke(apiClient) {\n"
        "  if (allowed) return apiClient.post('/real');\n"
        "}\n",
        language="typescript",
    )
    real = next(token for token in tokens if token.kind == "string" and token.value == "/real")
    assert real.scope_id != "module"
    assert any(value.startswith("if_statement:") for value in real.control_path)
    assert not any(token.value == "/comment-only" for token in tokens)


def test_web_extractor_resolves_imported_custom_client_wrapper() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        api = root / "api.js"
        app = root / "app.js"
        api.write_text(
            "export const post = (path) => fetch('/api' + path);\n",
            encoding="utf-8",
        )
        app.write_text(
            "import { post as apiPost } from './api.js';\napiPost('/users');\n",
            encoding="utf-8",
        )
        artifacts = [
            {
                "path": path.name,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "retrievalApproved": True,
                "url": f"https://owned.example/{path.name}",
                "documentBaseUrl": "https://owned.example/",
            }
            for path in (api, app)
        ]
        manifest = root / "manifest.json"
        manifest.write_text(
            json.dumps({"schemaVersion": 1, "deploymentEpoch": "fixture", "artifacts": artifacts}),
            encoding="utf-8",
        )
        record = extract(manifest, root)
        resolved = next(
            row for row in record["endpointCandidates"]
            if row["semanticPathTemplate"] == "/api/users"
        )
        assert resolved["callee"] == "apiPost"
        assert resolved["expressionFullyResolved"] is True
        app_ledger = next(row for row in record["artifactLedger"] if row["path"] == "app.js")
        assert "apiPost" in app_ledger["astFrontend"]["customWrappers"]


def test_next_chunk_manifest_links_webpack_module_identity() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        chunk = root / "app.js"
        chunk.write_text("const moduleValue = require(123);\n", encoding="utf-8")
        manifest = root / "build-manifest.json"
        manifest.write_text(
            json.dumps({"pages": {"123": ["static/chunks/app-123.js"]}}),
            encoding="utf-8",
        )
        facts, _ = scan_javascript(
            chunk, root, "generated", set(), set(), 1024 * 1024
        )
        facts.extend(manifest_facts(manifest, root))
        relation = next(
            row for row in build_relations(root, facts)
            if row["kind"] == "manifest-module-identity"
        )
        assert relation["identity"] == "123"
        assert relation["chunks"] == ["static/chunks/app-123.js"]


def test_server_action_reference_is_classified_from_compiled_binding() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        chunk = root / "action.js"
        chunk.write_text(
            'const submit = createServerReference("action-id-123", callServer);\n',
            encoding="utf-8",
        )
        manifest = root / "manifest.json"
        manifest.write_text(
            json.dumps(
                {
                    "schemaVersion": 1,
                    "deploymentEpoch": "fixture",
                    "artifacts": [
                        {
                            "path": chunk.name,
                            "sha256": hashlib.sha256(chunk.read_bytes()).hexdigest(),
                            "retrievalApproved": True,
                            "url": "https://owned.example/action.js",
                            "documentBaseUrl": "https://owned.example/",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        record = extract(manifest, root)
        action = next(
            row for row in record["endpointCandidates"]
            if row["operationKind"] == "server-action"
        )
        assert action["rpcAction"] == "action-id-123"


def test_custom_smt_accepts_bitvectors_strings_and_arrays() -> None:
    smt, names = custom_smt(
        {
            "variables": [
                {"name": "tag", "sort": "(_ BitVec 8)", "min": 1, "max": 255},
                {"name": "label", "sort": "String", "minLength": 2, "maxLength": 4},
                {"name": "memory", "sort": "(Array (_ BitVec 8) (_ BitVec 16))"},
            ],
            "assertions": [
                "(assert (= tag (_ bv7 8)))",
                '(assert (= label "ok"))',
                "(assert (= (select memory (_ bv1 8)) (_ bv2 16)))",
            ],
        }
    )
    assert names == ["tag", "label", "memory"]
    assert "(declare-const tag (_ BitVec 8))" in smt
    assert "(str.len label)" in smt
    assert "(Array (_ BitVec 8) (_ BitVec 16))" in smt
    if shutil.which("z3"):
        completed = subprocess.run(
            ["z3", "-in"], input=smt, text=True, capture_output=True, check=True
        )
        model = parse_model(completed.stdout, names)
        assert model["tag"] == 7
        assert model["label"] == "ok"
        assert "smtlibValue" in model["memory"]


def test_cpg_lifter_emits_reachability_and_invariant_break_queries() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        witness = root / "path.json"
        output = root / "queries.json"
        witness.write_text(
            json.dumps(
                {
                    "variables": [
                        {"name": "length", "sort": "(_ BitVec 32)"},
                        {"name": "allocated", "sort": "(_ BitVec 32)"},
                    ],
                    "branchConditions": ["length > 0"],
                    "targetCondition": "length <= 4294967295",
                    "safetyInvariant": "allocated >= length",
                    "sourcePath": ["decode", "allocate", "copy"],
                }
            ),
            encoding="utf-8",
        )
        completed = subprocess.run(
            [
                sys.executable, str(PROJECT / "scripts" / "cpg_to_smt.py"),
                str(witness), "--output", str(output), "--no-solve",
            ],
            text=True, capture_output=True, check=False,
        )
        assert completed.returncode == 0, completed.stderr
        record = json.loads(output.read_text(encoding="utf-8"))
        assert "(not (bvuge allocated length))" in record["queries"]["invariantBreak"]["smtlib"]
        assert record["sourcePath"] == ["decode", "allocate", "copy"]


def test_controlled_read_and_pointer_disclosure_require_challenge_canary() -> None:
    challenge = "4142434445464748"
    pid = 4242
    # Phase 0.3: target-authored stdout JSON self-reports must be rejected
    read_json = {
        "targetPid": pid,
        "canaryAllocation": allocation(0x1000),
        "canaryHex": challenge,
        "read": {"address": "0x1000", "bytesHex": challenge},
    }
    matched, _ = evaluate_assertion(
        {"id": "read", "kind": "controlled-read"}, return_code=0,
        process_id=pid, challenge_hex=challenge,
        stdout=(json.dumps(read_json) + "\n").encode(), stderr=b"",
    )
    assert not matched

    # Out-of-band ASan private log READ telemetry + disclosed raw canary passes
    asan_read_log = (
        f"=={pid}==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000001000\n"
        f"READ of size 8 at 0x602000001000 thread T0\n"
        f"0x602000001000 is located 0 bytes to the right of 16-byte region [0x602000000ff0,0x602000001000)\n"
    ).encode("utf-8")
    matched, observed = evaluate_assertion(
        {"id": "read", "kind": "controlled-read"}, return_code=-6,
        process_id=pid, challenge_hex=challenge,
        stdout=bytes.fromhex(challenge), stderr=b"",
        asan_log=asan_read_log,
    )
    assert matched and observed["challengeCanaryMatched"]

    pointer = 0x602000001000
    matched, observed = evaluate_assertion(
        {"id": "pointer", "kind": "pointer-disclosure", "pointerBytes": 8},
        return_code=-6, process_id=pid, challenge_hex=challenge,
        stdout=pointer.to_bytes(8, "little") + bytes.fromhex(challenge), stderr=b"",
        asan_log=asan_read_log,
    )
    assert matched and observed["pointerMatched"]


def test_tsan_and_msan_are_first_class_build_roles() -> None:
    assert {"asan", "ubsan", "tsan", "msan"}.issubset(BUILD_ROLES)
    assert SANITIZER_CONFIG["tsan"]["gn"] == ("is_tsan",)
    assert SANITIZER_CONFIG["msan"]["gn"] == ("is_msan",)
    for role in ("ubsan", "tsan", "msan"):
        parsed = provenance_parser().parse_args(
            [
                "capture", "/campaign", "fixture", "--kind", "d8",
                "--role", role, "--checkout", "/source", "--build-dir", "/build",
                "--binary", "/build/d8", "--target", "d8", "--output", "/manifest",
            ]
        )
        assert parsed.role == role
