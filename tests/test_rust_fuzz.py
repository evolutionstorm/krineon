"""cargo-fuzz in ``hunt``: the project's own targets, generated ones, and reasons when it cannot run."""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.discovery import run_budgeted_hunt
from krineon.discovery.rust_fuzz import _calls, _classify, _leave_out, _nightly, _objects, _parameters, _program, is_rust_target, prepare_rust_targets, rust_tools
from krineon.kernel import IngressSpec, ProofKernel, TargetKind, TargetSpec
from krineon.store import CampaignStore, list_nodes

LIB = r"""//! pub fn not_code(data: &[u8]) {}
pub mod text;
mod private;
pub fn third(data: &[u8]) -> u8 {
    if data.len() > 2 && data[0] == b'K' { data[data[1] as usize] } else { 0 }
}
pub fn raw(data: &[u8], n: u8) -> u8 {
    if data.len() > 3 && data[0] == b'R' && n > 200 { unsafe { *data.to_vec().as_ptr().add(n as usize) } } else { 0 }
}
pub fn careful(data: &[u8]) -> usize { data.iter().filter(|b| **b == b'a').count() }
pub fn delete_file(path: &str) { let _ = path; }
fn hidden(data: &[u8]) { let _ = data; }
"""
TEXT = r"""use std::io::Read;
pub struct Shape { pub sides: u8 }
struct Secret;
pub struct Holder<T> { pub inner: T }
impl std::str::FromStr for Shape {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> { Ok(Shape { sides: s.len() as u8 }) }
}
impl Shape {
    /// Reads a shape.
    ///
    /// # Panics
    /// When there is nothing to read.
    pub fn read<R: Read>(mut input: R, strict: bool) -> Self {
        let mut one = [0u8; 1];
        input.read_exact(&mut one).unwrap();
        Shape { sides: if strict { 3 } else { one[0] } }
    }
    pub fn grow(&mut self, by: &str) { self.sides += by.len() as u8; }
}
impl Secret { pub fn parse(s: &str) { let _ = s; } }
impl<T> Holder<T> { pub fn parse(s: &str) { let _ = s; } }
"""
OWN = "#![no_main]\nlibfuzzer_sys::fuzz_target!(|data: &[u8]| { assert!(shapes::careful(data) < 2, \"too many\"); });\n"
OWN_TOML = """[package]
name = "own-fuzz"
version = "0.0.0"
edition = "2021"
[package.metadata]
cargo-fuzz = true
[dependencies]
libfuzzer-sys = "0.4"
[dependencies.shapes-lib]
path = ".."
[[bin]]
name = "own"
path = "fuzz_targets/own.rs"
test = false
doc = false
[workspace]
"""
TOML = '[package]\nname = "shapes-lib"\nversion = "0.1.0"\nedition = "2021"\n[lib]\nname = "shapes"\n'


def _usable() -> bool:
    cached = Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo") / "registry" / "cache"
    return rust_tools()[0] is not None and any(cached.glob("*/libfuzzer-sys-0.4*"))


class RustCase(unittest.TestCase):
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

    def write(self, files: dict[str, str]) -> None:
        for name, text in files.items():
            path = self.src / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")

    def target(self, *command: str) -> TargetSpec:
        spec = TargetSpec(
            spec_id="t",
            kind=TargetKind.GIT_BUILD,
            source_uri=str(self.src),
            revision="r1",
            ingress=IngressSpec(kind="stdin"),
            build_command=command,
            benign_baseline=b"hello\n",
        )
        self.kernel.registry.register(spec)
        return spec

    def hunt(self, **options: Any) -> dict[str, Any]:
        return run_budgeted_hunt(self.store, self.kernel, ["t"], max_rounds=1, **options)


METHODS = r"""
#[derive(Default)]
pub struct Queue { items: Vec<u8>, closed: bool }
impl Queue {
    pub fn with_room(n: usize) -> Self { Queue { items: Vec::with_capacity(n), closed: false } }
    pub fn read(data: &[u8]) -> Option<Self> { if data.len() > 9 { None } else { Some(Queue { items: data.to_vec(), closed: false }) } }
    pub fn push(&mut self, more: &[u8]) { if !self.closed { self.items.extend_from_slice(more); } }
    pub fn close(&mut self) { self.closed = true; self.items.clear(); }
    pub fn last(&self) -> u8 { if self.closed { self.items[0] } else { 0 } }
    /// # Panics
    /// When it is out of range.
    pub fn at(&self, n: usize) -> u8 { self.items[n] }
    pub fn reserve(&mut self, n: usize) { self.items.reserve(n); }
    #[cfg(feature = "never")]
    pub fn gone(&self, n: u8) {}
    pub fn finish(self) {}
    pub fn odd(&self, other: &Queue) {}
}
pub struct Bare { pub n: u8 }
impl Bare { pub fn grow(&mut self, by: &str) {} }
"""


class PrepareTests(RustCase):
    def test_methods_get_one_program(self) -> None:
        found = {label: (program, path) for label, program, path in _objects(METHODS, "shapes")}
        self.assertEqual(list(found), ["Queue::methods"], "Bare cannot be made")
        program, path = found["Queue::methods"]
        self.assertEqual(path, "shapes::Queue")
        for wanted in ("Queue as Default", "Some(shapes::Queue::with_room(a0 % 4096))", "{ shapes::Queue::read(a0) }", "it.push(a0)", "it.close()", "it.last()", "it.reserve(a0 % 4096)"):
            self.assertIn(wanted, program)
        for unwanted in ("it.at(", "it.finish(", "it.odd("):
            self.assertNotIn(unwanted, program)

    def test_public_functions_become_targets(self) -> None:
        self.write({"Cargo.toml": TOML, "Cargo.lock": "version = 4\n", "src/lib.rs": LIB, "src/text.rs": TEXT, "src/private.rs": "pub fn no(d: &[u8]) {}\n"})
        self.write({"fuzz/Cargo.toml": OWN_TOML, "fuzz/fuzz_targets/own.rs": OWN, "target/x/Cargo.toml": TOML, "target/x/src/lib.rs": LIB})
        targets = prepare_rust_targets(self.src)
        self.assertEqual([t.key for t in targets if not t.tests], ["fuzz:own"])
        self.assertEqual(
            [(t.tests, t.may_panic) for t in targets if t.tests],
            [("<shapes::text::Shape as std::str::FromStr>::from_str", False), ("shapes::third", False), ("shapes::raw", False), ("shapes::careful", False), ("shapes::text::Shape", False), ("shapes::text::Shape::read", True)]
            if targets[1].tests.startswith("<")
            else [("shapes::third", False), ("shapes::raw", False), ("shapes::careful", False), ("<shapes::text::Shape as std::str::FromStr>::from_str", False), ("shapes::text::Shape", False), ("shapes::text::Shape::read", True)],
        )
        self.assertEqual((self.src / "krineon-fuzz" / "Cargo.lock").read_text(encoding="utf-8"), "version = 4\n")

    def test_names_passed_on_by_a_private_module(self) -> None:
        inner = "pub fn a(d: &[u8]) {}\npub fn b(d: &[u8]) {}\npub struct C;\nimpl C { }\nimpl C {\n    pub fn new<T: AsRef<[u8]>>(d: T) {}\n}\n"
        self.write({"Cargo.toml": TOML, "src/lib.rs": "mod p;\nmod q;\nmod r;\npub use p::{a, C, b as z};\npub use crate::q::*;\n", "src/p.rs": inner, "src/q/mod.rs": inner.replace("a(", "qa("), "src/r.rs": inner})
        self.assertEqual({t.tests for t in prepare_rust_targets(self.src)}, {"shapes::a", "shapes::C::new", "shapes::qa", "shapes::b"})

    def test_calls_that_do_not_compile_are_left_out(self) -> None:
        program = next(iter(_objects(METHODS, "shapes")))[1]
        path = self.root / "queue_methods.rs"
        path.write_text(program, encoding="utf-8")
        line = next(i for i, text in enumerate(program.split("\n"), 1) if "it.gone(" in text)
        log = f"error[E0599]: no method named `gone` found\n  --> fuzz_targets/queue_methods.rs:{line}:40\n   |\n"
        self.assertTrue(_leave_out(path, log))
        left = path.read_text(encoding="utf-8")
        self.assertNotIn("it.gone(", left)
        self.assertIn("it.push(a0)", left)
        self.assertFalse(_leave_out(path, log), "a second try would change nothing")
        self.assertFalse(_leave_out(path, log.replace("queue_methods", "other")))

    def test_parameters_and_programs(self) -> None:
        for raw, generics, expected in (
            ("data: &'a [u8], n: u32,", "<'a>", ["&[u8]", "u32"]),
            ("mut input: R", "<R: std::io::Read>", ["implRead"]),
            ("text: impl AsRef<str>", "", ["implAsRef<str>"]),
            ("n: u32", "", None),
            ("&self, s: &str", "", None),
            ("s: &str, m: HashMap<String, u8>", "", None),
        ):
            with self.subTest(raw):
                self.assertEqual(_parameters(raw, generics), expected)
        self.assertIn("|input: (&[u8], u8)| {\n    let (a0, a1) = input;\n    let _ = x::f(&mut { a0 }, a1);", _program("x::f({})", ["&mut&[u8]", "u8"]))
        nested = "pub mod a { pub fn f(d: &[u8]) {} }\nmod b {\n    pub fn g(d: &[u8]) {}\n}\nmacro_rules! m { () => {\n    pub fn h(d: &[u8]) {}\n} }\n"
        self.assertEqual([call for _, call, _, _ in _calls(nested, "x")], [])
        self.assertEqual([call for _, call, _, _ in _calls("pub mod a {\n    pub fn f(d: &[u8]) {}\n}\n", "x")], ["x::a::f({})"])

    def test_which_crash_and_where(self) -> None:
        self.write({"src/lib.rs": "\n" * 9})
        new = "thread '<unnamed>' (7) panicked at src/lib.rs:4:9:\nattempt to add with overflow\nnote: run with\n"
        old = f"thread '<unnamed>' panicked at 'index out of\nbounds', {self.src}/src/lib.rs:5:1\nnote: run\n"
        std = f"thread '<unnamed>' panicked at /rustc/a/library/core/src/x.rs:4:9:\nno\nstack backtrace:\n   1: f\n             at {self.src}/src/lib.rs:6:1\n"
        asan = f"==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n    #0 0x55 in x::y {self.src}/src/lib.rs:7:1\n"
        for log, expected in (
            (new, ("panic: attempt to add with overflow", "src/lib.rs", 4)),
            (old, ("panic: index out of bounds", "src/lib.rs", 5)),
            (std, ("panic: no", "src/lib.rs", 6)),
            (asan, ("AddressSanitizer: heap-buffer-overflow", "src/lib.rs", 7)),
            ("nothing", ("", "", 0)),
        ):
            with self.subTest(expected):
                self.assertEqual(_classify(log, self.src), expected)

    def test_tools(self) -> None:
        self.assertEqual(_nightly("stable-x (default)\nnightly-2026-01-16-x\nnightly-2026-08-20-x\n"), "nightly-2026-08-20-x")
        self.assertEqual(_nightly("nightly-2026-01-16-x\nnightly-x\n"), "nightly-x")
        self.assertEqual(_nightly("stable-x\n"), "")
        with mock.patch.dict(os.environ, {"PATH": str(self.root), "HOME": str(self.root)}):
            self.assertEqual(rust_tools(), (None, "Rust fuzzing needs cargo and cargo-fuzz and rustup"))
            self.write({"Cargo.toml": TOML, "src/lib.rs": LIB})
            self.target("true")
            self.assertIn("Rust fuzzing needs cargo", " ".join(self.hunt(budget_minutes=0.05)["warnings"]))

    def test_a_c_build_beside_rust_code_is_not_a_rust_target(self) -> None:
        self.write({"Cargo.toml": TOML})
        spec = self.target("clang", "-o", "{out}/target", "a.c")
        self.assertFalse(is_rust_target(spec))


@unittest.skipUnless(shutil.which("clang") and _usable(), "cargo-fuzz, a nightly toolchain and a cached libfuzzer-sys are required")
class HuntTests(RustCase):
    def test_a_panic_and_a_memory_fault_become_leads(self) -> None:
        broken = "pub fn odd(data: &[u8]) -> u8 { data.len() as u8 }\n#[cfg(feature = \"never\")]\npub fn gone(data: &[u8]) {}\n"
        self.write({"Cargo.toml": TOML, "src/lib.rs": LIB.replace("pub mod text;\nmod private;\n", "\n\n").replace("pub fn careful", "fn careful") + broken})
        self.target("cargo", "build")
        report = self.hunt(budget_minutes=0.67)
        found = {lead["summary"].split(":")[2]: lead for lead in report["leads"]}
        self.assertIn("index out of bounds", found["third"]["summary"], report)
        self.assertEqual((found["third"]["filePath"], found["third"]["startLine"]), ("src/lib.rs", 5))
        self.assertIn("AddressSanitizer", found["raw"]["summary"])
        self.assertEqual(set(found), {"third", "raw"})
        self.assertEqual(report["rounds"][0]["driverMode"], "cargo-fuzz")
        # Genuine ASan memory fault is mechanically verified as harness-only; Rust panic stays a lead only.
        self.assertEqual([v["oracleId"] for v in report["confirmedVerdicts"]], ["asan-fault"], report["confirmedVerdicts"])
        self.assertEqual(report["confirmedVerdicts"][0]["proofTier"], "harness-only")
        self.assertTrue(any("gone did not run" in w and "E0425" in w for w in report["warnings"]), report["warnings"])
        rules = {n["payload"]["function"]: n["payload"]["ruleId"] for n in list_nodes(self.store.conn, kind="lead")}
        self.assertEqual(rules, {"shapes::third": "rust-fuzz-panic", "shapes::raw": "rust-fuzz-memory-fault"})

    def test_methods_that_break_in_a_certain_order(self) -> None:
        self.write({"Cargo.toml": TOML, "src/lib.rs": METHODS.replace("pub fn read(", "fn read(")})
        self.target("cargo", "build")
        report = self.hunt(budget_minutes=0.15)
        self.assertEqual([lead["summary"][:22] for lead in report["leads"]], ["shapes::Queue: panic: "], report)
        self.assertIn("index out of bounds", report["leads"][0]["summary"])
        self.assertEqual(report["leads"][0]["startLine"], METHODS.split("pub fn last")[0].count("\n") + 1)

    def test_a_size_from_the_input(self) -> None:
        code = """pub fn table(data: &[u8]) -> Vec<u8> {
    if data.len() < 5 { return Vec::new(); }
    let n = u32::from_le_bytes([data[1], data[2], data[3], data[4]]) as usize;
    let mut cells = vec![0u8; n]; if n > 0 { cells[n - 1] = 1; } cells
}
"""
        self.write({"Cargo.toml": TOML, "src/lib.rs": code})
        self.target("cargo", "build")
        report = self.hunt(budget_minutes=0.15)
        self.assertTrue(any("of memory at once in shapes::table" in lead["summary"] for lead in report["leads"]), report)

    def test_an_endless_loop(self) -> None:
        code = "pub fn skip(data: &[u8]) -> usize { let mut at = 0; while at < data.len() { at += (data[at] != 126) as usize; } at }\n"
        self.write({"Cargo.toml": TOML, "src/lib.rs": code})
        self.target("cargo", "build")
        report = self.hunt(budget_minutes=0.15)
        self.assertTrue(any(lead["summary"].endswith(("over 5 seconds in skip", "over 5 seconds in shapes::skip")) for lead in report["leads"]), report)
        self.assertEqual({lead["filePath"] for lead in report["leads"]}, {"src/lib.rs"})

    def test_the_projects_own_target_runs(self) -> None:
        self.write({"Cargo.toml": TOML, "src/lib.rs": "pub fn careful(data: &[u8]) -> usize { data.iter().filter(|b| **b == b'a').count() }\n"})
        self.write({"fuzz/Cargo.toml": OWN_TOML, "fuzz/fuzz_targets/own.rs": OWN})
        self.target("cargo", "build")
        report = self.hunt(budget_minutes=0.34)
        self.assertEqual([lead["summary"] for lead in report["leads"]], ["own: panic: too many"], report)
        self.assertGreater(report["rounds"][0]["executions"], 1000)
        self.assertGreater(report["rounds"][0]["maxCov"], 1)

    def test_a_crate_that_is_not_cached_is_named(self) -> None:
        self.write({"Cargo.toml": TOML + '[dependencies]\nkrineon-no-such-crate = "1"\n', "src/lib.rs": LIB.split("pub fn raw")[0].replace("pub mod text;\nmod private;\n", "")})
        self.target("cargo", "build")
        self.assertIn("not in the local cargo cache", " ".join(self.hunt(budget_minutes=0.1)["warnings"]))


if __name__ == "__main__":
    unittest.main()
