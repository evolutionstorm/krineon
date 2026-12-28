"""Engines beside libFuzzer: AFL++, native Go fuzzing, call-sequence harnesses and the tool command."""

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

from krineon.discovery import generate_library_targets, run_budgeted_hunt
from krineon.discovery.harness_gen import _DESTROY_RE, CFunction, _Api
from krineon.discovery.go_fuzz import _parameters, prepare_go_targets
from krineon.kernel import IngressSpec, ProofKernel, TargetKind, TargetSpec
from krineon.store import CampaignStore, list_nodes

# Handles only the first request of a process. In one long process every later input is ignored.
ONCE = r"""
#include <stdio.h>
#include <stdlib.h>
static int served;
int main(void) {
    char b[64];
    size_t n = fread(b, 1, sizeof b, stdin);
    if (served++) exit(3);
    volatile char *p = malloc(8);
    if (n > 2 && b[0] == 'K' && b[1] == 'R' && b[2] > 'a') p[(int)b[2]] = 1;
    free((void *)p);
    return 0;
}
"""

STACK_H = """#ifndef ST_H
#define ST_H
#include <stddef.h>
typedef struct st *st_t;
typedef struct buf { char *data; size_t len; } buf;
st_t st_new(void);
int st_push(st_t s, const char *data, size_t len);
int st_reset(st_t s);
int st_top(const st_t s);
void st_free(st_t s);
void buf_init(buf *b);
int buf_add(buf *b, const char *data, size_t len);
int buf_first(const buf *b);
int buf_copy(buf *to, const buf *from);
void buf_free(buf *b);
#endif
"""
STACK_C = """#include "st.h"
#include <stdlib.h>
#include <string.h>
struct st { char *top; size_t len; };
st_t st_new(void) { return calloc(1, sizeof(struct st)); }
int st_push(st_t s, const char *d, size_t n) { free(s->top); s->top = malloc(n + 1); memcpy(s->top, d, n); s->top[n] = 0; s->len = n; return 0; }
int st_reset(st_t s) { free(s->top); @FIX@ s->len = 0; return 0; }
int st_top(const st_t s) { return s->top ? s->top[0] : -1; }
void st_free(st_t s) { free(s->top); free(s); }
void buf_init(buf *b) { b->data = NULL; b->len = 0; }
int buf_add(buf *b, const char *d, size_t n) { b->data = realloc(b->data, b->len + n + 1); memcpy(b->data + b->len, d, n); b->len += n; return 0; }
int buf_first(const buf *b) { return b->len ? b->data[0] : -1; }
int buf_copy(buf *t, const buf *f) { return f->len ? buf_add(t, f->data, f->len) : 0; }
void buf_free(buf *b) { free(b->data); buf_init(b); }
"""

MAP_H = """#ifndef MAP_H
#define MAP_H
#include <stddef.h>
typedef struct map map;
map *map_new(void);
int map_put(map *m, const char *data, size_t len);
int map_delete_entry(map *m, const char *data, size_t len);
int map_last(const map *m);
int map_label(map *m, const char *text, size_t len);
int map_at(const map *m, int index);
int map_merge(map *to, map *from);
void map_close_all(map *m);
void map_free(map *m);
#endif
"""
MAP_C = """#include "map.h"
#include <stdlib.h>
#include <string.h>
struct map { char *entry, *last; int cells[4]; char *text; };
map *map_new(void) { return calloc(1, sizeof(map)); }
int map_put(map *m, const char *d, size_t n) { free(m->entry); m->entry = malloc(n + 1); memcpy(m->entry, d, n); m->entry[n] = 0; m->last = m->entry; return 0; }
int map_delete_entry(map *m, const char *d, size_t n) { free(m->entry); m->entry = NULL; return n ? d[0] : 0; }  /* keeps last */
int map_last(const map *m) { return m->last ? m->last[0] : -1; }
int map_label(map *m, const char *t, size_t n) { char *b = malloc(300); if (n) memcpy(b, t, n); free(m->text); m->text = b; return b[0]; }
int map_at(const map *m, int i) { int *c = malloc(sizeof m->cells); memcpy(c, m->cells, sizeof m->cells); int v = i > 3 || i < -1 ? 0 : c[i]; free(c); return v; }
int map_merge(map *to, map *from) { char *t = from->text; if (!t) return 0; free(to->text); to->text = malloc(300); memcpy(to->text, t, 1); return 0; }
void map_close_all(map *m) { map_free(m); }
void map_free(map *m) { free(m->entry); free(m->text); free(m); }
"""

GO_CODE = """package shapes

import "io"

// Parse reads a shape.
func Parse(data []byte) int {
	if len(data) > 1 && data[0] == 'S' {
		sizes := []int{1, 2, 3}
		return sizes[int(data[1])%8]
	}
	return 0
}

func Count(r io.Reader, limit int) int {
	raw, _ := io.ReadAll(r)
	return len(raw)
}

func OpenShape(name string) int { panic("must not be fuzzed") }
func Draw(s *int) int { return *s }
"""
GO_TEST = """package shapes

import "testing"

func FuzzCount(f *testing.F) {
	f.Add("a")
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 3 {
			t.Fatalf("too long: %d", len(s))
		}
	})
}
"""


class EngineCase(unittest.TestCase):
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

    def target(self, *build: str, **files: str) -> None:
        for name, text in files.items():
            (self.src / name.replace("_dot_", ".")).write_text(text, encoding="utf-8")
        self.kernel.registry.register(
            TargetSpec(
                spec_id="t",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(self.src),
                revision="r1",
                ingress=IngressSpec(kind="stdin"),
                build_command=build,
                benign_baseline=b"hello\n",
            )
        )


@unittest.skipUnless(shutil.which("afl-fuzz") and shutil.which("clang"), "AFL++ and clang are required")
class AflTests(EngineCase):
    def hunt(self, engine: str) -> dict[str, Any]:
        build = ("clang", "-g", "-O1", "-fsanitize=address", "{src}/a.c", "-o", "{out}/target")
        self.target(*build, a_dot_c=ONCE)
        return run_budgeted_hunt(self.store, self.kernel, ["t"], budget_minutes=0.25, max_rounds=1, engine=engine)

    def test_a_target_that_keeps_state_needs_a_fresh_process(self) -> None:
        report = self.hunt("auto")
        (entry,) = report["rounds"]
        self.assertEqual(entry["driverMode"], "libfuzzer", report)
        self.assertGreater(entry["afl"]["executions"], 100)
        self.assertEqual(len(report["confirmedVerdicts"]), 1, report)
        self.assertEqual(report["warnings"], [])

    def test_afl_alone(self) -> None:
        report = self.hunt("afl")
        self.assertEqual(report["rounds"][0]["driverMode"], "afl", report)
        self.assertEqual(len(report["confirmedVerdicts"]), 1, report)
        self.assertIn("main", report["confirmedVerdicts"][0]["crashSignature"])


@unittest.skipUnless(shutil.which("go"), "go is required")
class GoTests(EngineCase):
    def test_panics_and_failed_checks_become_leads(self) -> None:
        files = {"go_dot_mod": "module shapes\n\ngo 1.22\n", "shapes_dot_go": GO_CODE, "shapes_test_dot_go": GO_TEST}
        self.target("go", "build", "-o", "{out}/target", ".", **files)
        report = run_budgeted_hunt(self.store, self.kernel, ["t"], budget_minutes=0.5, max_rounds=1)
        found = {lead["summary"] for lead in report["leads"]}
        self.assertTrue(any("Parse: panic: runtime error: index out of range" in s for s in found), report)
        self.assertTrue(any("FuzzCount: shapes_test.go" in s and "too long" in s for s in found), report)
        self.assertEqual(report["confirmedVerdicts"], [])
        parse = next(n["payload"] for n in list_nodes(self.store.conn, kind="lead") if n["payload"]["function"] == "Parse")
        self.assertEqual((parse["filePath"], parse["startLine"]), ("shapes.go", 9))

    def go(self, code: str, minutes: float, test: str = "") -> dict[str, Any]:
        files = {"go_dot_mod": "module shapes\n\ngo 1.22\n", "shapes_dot_go": "package shapes\n" + code}
        self.target("go", "build", ".", **files, **({"shapes_test_dot_go": test} if test else {}))
        return run_budgeted_hunt(self.store, self.kernel, ["t"], budget_minutes=minutes, max_rounds=1)

    def test_fuzzing_goes_on_behind_the_first_panic(self) -> None:
        code = """func Parse(b []byte) byte {
	if len(b) == 3 {
		return b[len(b)]
	}
	if len(b) > 5 && b[0] == 'G' {
		return b[len(b)+1]
	}
	return 0
}
"""
        own = """package shapes_test

import ("testing"; "shapes")

func FuzzOwn(f *testing.F) { f.Fuzz(func(t *testing.T, b []byte) { shapes.Parse(b) }) }
"""
        for test in ("", own):
            with self.subTest(own=bool(test)):
                report = self.go(code, 0.25, test)
                self.assertEqual({(lead["filePath"], lead["startLine"]) for lead in report["leads"]}, {("shapes.go", 4), ("shapes.go", 7)}, report)

    def test_goroutines_that_race(self) -> None:
        code = """import "sync"

func Sum(b []byte) int {
	var all sync.WaitGroup
	var lock sync.Mutex
	total := 0
	for _, c := range b {
		all.Add(1)
		go func() {
			defer all.Done()
			LOCK
			total += int(c)
			UNLOCK
		}()
	}
	all.Wait()
	return total
}
"""
        report = self.go(code.replace("UNLOCK", "").replace("LOCK", "_ = &lock"), 0.2)
        self.assertEqual([(lead["summary"], lead["filePath"], lead["startLine"]) for lead in report["leads"]], [(".: Sum: data race", "shapes.go", 13)], report)

    def test_goroutines_with_a_lock_are_silent(self) -> None:
        code = """import "sync"

func Sum(b []byte) int {
	var all sync.WaitGroup
	var lock sync.Mutex
	total := 0
	for _, c := range b {
		all.Add(1)
		go func() { defer all.Done(); lock.Lock(); defer lock.Unlock(); total += int(c) }()
	}
	all.Wait()
	return total
}
"""
        report = self.go(code, 0.2)
        self.assertEqual((report["leads"], report["warnings"]), ([], []), report)

    def test_slow_and_memory_heavy_go_inputs(self) -> None:
        slow = "func Wait(b []byte) int {\n\tn := 0\n\tfor len(b) > 4 && b[0] != 0 {\n\t\tn++\n\t}\n\treturn n\n}\n"
        heavy = "var Kept []byte\n\nfunc Table(b []byte) {\n\tif len(b) > 4 {\n\t\tKept = make([]byte, int(b[1])<<24)\n\t}\n}\n"
        for code, expected in ((slow, ".: Wait: an input takes over 6 seconds"), (heavy, ".: Table: memory-heavy input: ")):
            with self.subTest(expected):
                report = self.go(code, 0.2)
                self.assertEqual([lead["summary"][: len(expected)] for lead in report["leads"]], [expected], report)

    def test_only_understood_functions_are_generated(self) -> None:
        self.target("true", go_dot_mod="module shapes\n", shapes_dot_go=GO_CODE)
        self.assertEqual([t.tests for t in prepare_go_targets(self.src)], ["Parse", "Count"])
        self.assertEqual(_parameters("a, b string, n int"), ["string", "string", "int"])
        self.assertEqual(_parameters("[]byte"), ["[]byte"])
        for raw in ("n int", "ctx context.Context, s string", "s ...string", ""):
            self.assertIsNone(_parameters(raw), raw)


@unittest.skipUnless(shutil.which("clang") and sys.platform.startswith("linux"), "clang on Linux is required")
class SequenceTests(EngineCase):
    def library(self, fix: str) -> dict[str, Any]:
        (self.src / "st.h").write_text(STACK_H, encoding="utf-8")
        (self.src / "st.c").write_text(STACK_C.replace("@FIX@", fix), encoding="utf-8")
        return generate_library_targets(self.kernel, self.src, revision="r1", header="st.h")

    def test_a_use_after_free_that_needs_three_calls(self) -> None:
        targets = {r["function"]: r for r in self.library("")["registered"]}
        self.assertIn("sequence-st-t", targets)
        self.assertIn("combines st_push, st_reset, st_top", targets["sequence-st-t"]["assumptions"])
        self.assertIn("combines buf_add, buf_first, buf_copy", targets["sequence-buf"]["assumptions"])
        report = run_budgeted_hunt(self.store, self.kernel, [targets["sequence-st-t"]["specId"]], budget_minutes=0.2, max_rounds=1)
        signatures = " ".join(v["crashSignature"] for v in report["confirmedVerdicts"])
        self.assertRegex(signatures, "heap-use-after-free|double-free", report)
        self.assertEqual({v["proofTier"] for v in report["confirmedVerdicts"]}, {"harness-only"})

    def test_a_correct_library_stays_silent(self) -> None:
        specs = [r["specId"] for r in self.library("s->top = NULL;")["registered"] if r["function"].startswith("sequence-")]
        specs = [s for s in specs if not s.endswith("-wide")]
        self.assertEqual(len(specs), 2)
        report = run_budgeted_hunt(self.store, self.kernel, specs, budget_minutes=0.2, max_rounds=2)
        self.assertEqual(report["confirmedVerdicts"], [], report)
        self.assertTrue(all(r["executions"] > 1000 for r in report["rounds"]), report)


    def test_wide_sequences_reach_integers_long_buffers_partial_ends_and_one_object_twice(self) -> None:
        (self.src / "map.h").write_text(MAP_H, encoding="utf-8")
        (self.src / "map.c").write_text(MAP_C, encoding="utf-8")
        targets = {r["function"]: r for r in generate_library_targets(self.kernel, self.src, revision="r1", header="map.h")["registered"]}
        plain, wide = targets["sequence-map"], targets["sequence-map-wide"]
        self.assertIn("map_delete_entry", " ".join(plain["assumptions"]))
        self.assertIn("map_close_all() was left out: it may end the object itself", plain["assumptions"])
        self.assertIn("every integer argument is valid", wide["assumptions"])
        seen: dict[str, str] = {}
        for spec in (plain, wide):
            report = run_budgeted_hunt(self.store, self.kernel, [spec["specId"]], budget_minutes=0.2, max_rounds=1)
            seen[spec["function"]] = " ".join(v["crashSignature"] for v in report["confirmedVerdicts"])
        self.assertRegex(seen["sequence-map"], r"map_last", seen)  # entry deleted, pointer kept
        self.assertRegex(seen["sequence-map"], r"map_label", seen)  # needs a name of more than 300 bytes
        self.assertNotRegex(seen["sequence-map"], r"map_at|map_merge", seen)
        self.assertRegex(seen["sequence-map-wide"], r"map_at", seen)  # needs an index of exactly -1
        self.assertRegex(seen["sequence-map-wide"], r"map_merge", seen)  # needs the same object twice

    def test_names_that_end_an_object_or_a_part_of_it(self) -> None:
        def fn(name: str, *types: str) -> CFunction:
            return CFunction(name, "void", tuple((t, "") for t in types))

        listed = [fn("mapFreeCache", "map *"), fn("map_free", "map *"), fn("freeze", "map *"), fn("map_delete", "map *", "const char *"),
                  fn("map_close_stream", "map *", "int"), fn("map_close", "map *", "int")]  # fmt: skip
        api = _Api({f.name: f for f in listed}, {})
        self.assertEqual(api.unary("map *", _DESTROY_RE).name, "map_free")
        self.assertIsNone(_DESTROY_RE.search("freeze"))
        parts = [f.name for f in listed if api.ends_part(f, "map *")]
        self.assertEqual(parts, ["map_delete", "map_close_stream"])


class ToolCommandTests(unittest.TestCase):
    def run_tool(self, *args: str) -> subprocess.CompletedProcess[str]:
        command = [str(PROJECT / "scripts" / "krineon"), "--compact", "tool", *args]
        return subprocess.run(command, capture_output=True, text=True, check=False, timeout=60)

    def test_every_listed_tool_starts(self) -> None:
        tools = json.loads(self.run_tool().stdout)["tools"]
        self.assertIn("fuzzer_orchestrator", tools)
        self.assertTrue(all(tools.values()), tools)
        shown = self.run_tool("cpg-query-service", "--help")
        self.assertEqual(shown.returncode, 0, shown.stderr)
        self.assertIn("cpg_query_service.py", shown.stdout)

    def test_unknown_names_and_exit_codes(self) -> None:
        refused = self.run_tool("../setup")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("unknown tool", refused.stdout + refused.stderr)
        self.assertEqual(self.run_tool("z3_boundary_solver", "--bits", "nope").returncode, 2)


if __name__ == "__main__":
    unittest.main()
