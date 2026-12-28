"""Stateless compiler-native discovery package (zero imports from legacy scripts)."""

from krineon.discovery.blindspots import run_blindspot_audit
from krineon.discovery.budgeted_hunt import (
    extract_seed_tokens,
    probe_compiler_backends,
    run_budgeted_hunt,
)
from krineon.discovery.artifacts import (
    ArtifactError,
    ArtifactLimits,
    extract_artifact,
    index_artifact,
    ingest_artifact,
    restore_sources,
)
from krineon.discovery.interfaces import inventory_interfaces, write_interface_inventory
from krineon.discovery.cleanroom import (
    CLEANROOM_EXCLUDED_DIRS,
    CLEANROOM_EXCLUDED_FILE_RE,
    cleanroom_search,
    is_cleanroom_excluded,
    is_cleanroom_excluded_dir,
    isolate_checkout,
    list_cleanroom_files,
    remove_isolated_checkout,
    verify_isolated_checkout,
)
from krineon.discovery.code_intel import (
    build_source_call_graph,
    find_sibling_patterns,
    function_distances,
    sweep_sibling_variants,
)
from krineon.discovery.compile_ctx import (
    discover_c_functions,
    extract_semantic_flags,
    find_compile_entry,
    load_compile_database,
)
from krineon.discovery.compose import (
    TOOL_AUTHORITY_CAPABILITIES,
    run_composition_analysis,
)
from krineon.discovery.harness_gen import generate_library_targets
from krineon.discovery.hydrate import (
    SUPPORTED_ECOSYSTEMS,
    hydrate_dependencies,
    load_hydrated_build_env,
    plan_dependency_hydration,
)
from krineon.discovery.prepass import MANIFEST_FILENAMES, run_prepass
from krineon.discovery.prune import prune_campaign
from krineon.discovery.repair import run_repair_bundle
from krineon.discovery.flows import explore_flow
from krineon.discovery.semantic import mine_invariants, run_differential, run_opt_differential
from krineon.discovery.variants import run_variants
from krineon.discovery.surfaces import discover_surfaces, finish_campaign, ledger_report, seed_ledger
from krineon.discovery.websocket import (
    WebSocketDiscoveryError,
    decode_ws_frame,
    encode_ws_frame,
    exchange_frames,
    read_frame,
)

__all__ = [
    "CLEANROOM_EXCLUDED_DIRS",
    "CLEANROOM_EXCLUDED_FILE_RE",
    "MANIFEST_FILENAMES",
    "SUPPORTED_ECOSYSTEMS",
    "TOOL_AUTHORITY_CAPABILITIES",
    "ArtifactError",
    "ArtifactLimits",
    "WebSocketDiscoveryError",
    "build_source_call_graph",
    "cleanroom_search",
    "decode_ws_frame",
    "discover_c_functions",
    "discover_surfaces",
    "encode_ws_frame",
    "exchange_frames",
    "extract_seed_tokens",
    "explore_flow",
    "extract_artifact",
    "extract_semantic_flags",
    "find_compile_entry",
    "finish_campaign",
    "find_sibling_patterns",
    "function_distances",
    "generate_library_targets",
    "hydrate_dependencies",
    "index_artifact",
    "ingest_artifact",
    "inventory_interfaces",
    "is_cleanroom_excluded",
    "is_cleanroom_excluded_dir",
    "isolate_checkout",
    "ledger_report",
    "list_cleanroom_files",
    "load_compile_database",
    "load_hydrated_build_env",
    "mine_invariants",
    "plan_dependency_hydration",
    "probe_compiler_backends",
    "prune_campaign",
    "read_frame",
    "remove_isolated_checkout",
    "run_blindspot_audit",
    "run_budgeted_hunt",
    "run_composition_analysis",
    "run_differential",
    "run_opt_differential",
    "run_prepass",
    "run_repair_bundle",
    "restore_sources",
    "seed_ledger",
    "run_variants",
    "sweep_sibling_variants",
    "verify_isolated_checkout",
    "write_interface_inventory",
]
