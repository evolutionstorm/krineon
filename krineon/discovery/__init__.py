"""Stateless compiler-native discovery package (zero imports from legacy scripts)."""

from krineon.discovery.blindspots import run_blindspot_audit
from krineon.discovery.calibration import calibration_scorecard, create_calibration_trap, grade_calibration
from krineon.discovery.budgeted_hunt import (
    export_coverage_frontier,
    extract_seed_tokens,
    probe_compiler_backends,
    run_budgeted_hunt,
    solve_guard_seeds,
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
from krineon.discovery.checksum_fuzz import (
    build_checksum_transparent_fuzzer,
    detect_integrity_gates,
    probe_checksum_sensitivity,
    repair_witness_checksums,
)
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
    extract_build_context,
    extract_semantic_flags,
    find_compile_entry,
    load_compile_database,
)
from krineon.discovery.compose import (
    TOOL_AUTHORITY_CAPABILITIES,
    run_composition_analysis,
)
from krineon.discovery.dag_solver import solve_and_promote_dag
from krineon.discovery.dto_schema import extract_dto_schemas, sample_from_dto
from krineon.discovery.harness_gen import generate_library_targets
from krineon.discovery.hypotheses import list_hypotheses, record_hypothesis, run_experiment
from krineon.discovery.microscopes import (
    CPG_QUERY_KINDS,
    MAX_STATIC_QUERIES_BEFORE_READ_OR_PROBE,
    REA_OPERATIONS,
    cpg_index,
    cpg_query,
    probe_available_microscopes,
    rea_ingest,
    run_challenger_infer,
    run_variant_sweep,
    z3_solve_bound,
)
from krineon.discovery.mental_model import (
    MODEL_CATEGORIES,
    build_vertical_slices,
    check_model_contradictions,
    find_symbol_writers,
    list_assumptions,
    list_model_rules,
    record_assumption,
    record_model_rule,
    render_invariant_card,
    resolve_assumption,
)
from krineon.discovery.risk_spec import (
    classify_risk_tier,
    evaluate_spec_rule,
    fold_tier_c_surfaces,
    list_spec_rules,
    record_spec_rule,
    schedule_risk_queue,
)
from krineon.discovery.hydrate import (
    SUPPORTED_ECOSYSTEMS,
    hydrate_dependencies,
    load_hydrated_build_env,
    plan_dependency_hydration,
)
from krineon.discovery.prepass import MANIFEST_FILENAMES, list_questions, run_prepass
from krineon.discovery.probe import promote_probe_to_target, run_probe
from krineon.discovery.research_loop import (
    CHALLENGE_VERDICTS,
    GUARD_CHALLENGE_QUESTIONS,
    MAX_CHUNK_LINES,
    NOTEBOOK_CATEGORIES,
    SANDBOX_TEMPORAL_WINDOW_RUBRIC,
    SIBLING_SWEEP_CHECKLIST,
    TARGET_ROLES,
    TENSION_PRIORITIES,
    TENSION_RESOLUTIONS,
    WEAPONIZATION_RUBRIC,
    add_notebook_entry,
    advance_epoch,
    build_subsystem_challenge_packet,
    claim_tension,
    epoch_status,
    file_in_scope,
    framework_research_policy,
    get_campaign_scope,
    is_site_mapped,
    justify_skip_file,
    list_notebook_entries,
    list_research_primitives,
    list_tensions,
    spawn_post_verdict_sibling_tension,
    production_files,
    push_tension,
    record_territory_map,
    render_notebook_card,
    require_sites_mapped,
    set_campaign_scope,
    submit_subsystem_challenge,
    submit_tension,
    territory_status,
    unchallenged_subsystems,
    unresolved_research_primitives,
)
from krineon.discovery.prune import prune_campaign
from krineon.discovery.repair import run_repair_bundle
from krineon.discovery.flows import explore_flow, synthesize_flows
from krineon.discovery.rust_fuzz import prepare_loom_crate_copy, rewrite_source_for_loom
from krineon.discovery.semantic import mine_invariants, run_differential, run_opt_differential, run_pipeline_differential
from krineon.discovery.variants import run_variants
from krineon.discovery.surfaces import depth_report, discover_surfaces, finish_campaign, ledger_report, seed_ledger
from krineon.discovery.topology import (
    RunningTopology,
    boot_topology,
    probe_topology_consistency,
    synthesize_topology_checks,
)
from krineon.discovery.traffic_tap import LoopbackTrafficTap, RecordedExchange, harvest_flows_from_tests, lift_trace_to_flows
from krineon.discovery.websocket import (
    H2_CLIENT_PREFACE,
    WebSocketDiscoveryError,
    decode_h2_frame,
    decode_ws_frame,
    encode_h2_continuation_split,
    encode_h2_frame,
    encode_ws_frame,
    encode_ws_fragments,
    exchange_concurrent_frames,
    exchange_frames,
    probe_protocol_differentials,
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
    "H2_CLIENT_PREFACE",
    "WebSocketDiscoveryError",
    "build_source_call_graph",
    "cleanroom_search",
    "decode_h2_frame",
    "decode_ws_frame",
    "discover_c_functions",
    "discover_surfaces",
    "encode_h2_continuation_split",
    "encode_h2_frame",
    "encode_ws_frame",
    "encode_ws_fragments",
    "exchange_concurrent_frames",
    "exchange_frames",
    "export_coverage_frontier",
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
    "probe_protocol_differentials",
    "prune_campaign",
    "read_frame",
    "remove_isolated_checkout",
    "run_blindspot_audit",
    "run_budgeted_hunt",
    "run_composition_analysis",
    "run_differential",
    "run_opt_differential",
    "run_pipeline_differential",
    "run_prepass",
    "run_repair_bundle",
    "restore_sources",
    "seed_ledger",
    "solve_guard_seeds",
    "synthesize_flows",
    "run_variants",
    "sweep_sibling_variants",
    "verify_isolated_checkout",
    "write_interface_inventory",
]
