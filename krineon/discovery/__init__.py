"""Stateless compiler-native discovery package (zero imports from legacy scripts)."""

from krineon.discovery.budgeted_hunt import (
    extract_seed_tokens,
    probe_compiler_backends,
    run_budgeted_hunt,
)
from krineon.discovery.code_intel import (
    build_source_call_graph,
    find_sibling_patterns,
    function_distances,
)
from krineon.discovery.compile_ctx import (
    discover_c_functions,
    extract_semantic_flags,
    find_compile_entry,
    load_compile_database,
)
from krineon.discovery.hydrate import (
    SUPPORTED_ECOSYSTEMS,
    hydrate_dependencies,
    load_hydrated_build_env,
    plan_dependency_hydration,
)
from krineon.discovery.prepass import MANIFEST_FILENAMES, run_prepass
from krineon.discovery.repair import run_repair_bundle
from krineon.discovery.websocket import (
    WebSocketDiscoveryError,
    decode_ws_frame,
    encode_ws_frame,
    exchange_frames,
    read_frame,
)

__all__ = [
    "MANIFEST_FILENAMES",
    "SUPPORTED_ECOSYSTEMS",
    "WebSocketDiscoveryError",
    "build_source_call_graph",
    "decode_ws_frame",
    "discover_c_functions",
    "encode_ws_frame",
    "exchange_frames",
    "extract_seed_tokens",
    "extract_semantic_flags",
    "find_compile_entry",
    "find_sibling_patterns",
    "function_distances",
    "hydrate_dependencies",
    "load_compile_database",
    "load_hydrated_build_env",
    "plan_dependency_hydration",
    "probe_compiler_backends",
    "read_frame",
    "run_budgeted_hunt",
    "run_prepass",
    "run_repair_bundle",
]
