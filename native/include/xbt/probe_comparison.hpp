#pragma once
#include "xbt/probe_session.hpp"
#include "xbt/pool_experiment.hpp"
#include "xbt/arena_dependency.hpp"
namespace xbt {
// Explicit local phase assignment. It does NOT establish that the
// one-shot runtime sampled the whole phase or actually reached it.
struct ProbePhaseRun {
    Sha256 run_id{};
    MemoryPhase phase=MemoryPhase::gameplay;
    bool trial=false,local_phase_complete=false,local_compatible=false;
};
struct ProbePhaseMetrics {
    MemoryPhase phase{};
    std::uint32_t baseline_runs{},trial_runs{},best_baseline_min_pages{},worst_trial_min_pages{};
    std::uint32_t best_baseline_rate{},worst_trial_rate{};
    std::int64_t conservative_gain_bytes{},conservative_rate_delta{};
};
struct ProbeCapacityComparison {
    bool comparable=false,all_local_compatible=false,observed_failure=false;
    std::int64_t conservative_gain_bytes{},conservative_rate_delta{};
    std::uint32_t total_pages{};
    std::vector<ProbePhaseMetrics> phases;
    std::string reason;
    bool all_recorders_usable=false;
};
// Narrow analysis of decoded reports, no authentication/patch authority.
// Expected candidate IDs and base scope must come from independent
// package reconstruction. Per-run configuration hashes intentionally differ.
struct ScopedPhaseReport {ProbePhaseRun declaration;ProbeReport report;};
ProbeCapacityComparison compare_sampled_probes(const MemoryScope& original_scope,
    const Sha256& raw_trial,const Sha256& baseline_candidate,const Sha256& trial_candidate,
    std::span<const ScopedPhaseReport>,std::span<const MemoryPhase> required);
using CapacityProbeReview=std::variant<PoolReview,ArenaDependencyReview>;
struct CapacityProbePair {
    CombinedProbeRequest trial_request;
    CombinedProbeExport baseline,trial;
    Sha256 raw_trial{},capacity_plan{},pair_id{};
    std::uint32_t cut_bytes{};
};
// Reuse exact baseline workspace, regenerate the reviewed raw capacity
// change, rebuild trial recorders and bind the new source/experiment.
// The fresh trial directory is itself a standard combined package.
CapacityProbePair export_capacity_probe_pair(const std::filesystem::path& baseline_package,
    const std::filesystem::path& new_trial_package,const CombinedProbeRequest& baseline,
    const MemorySession& before,const CapacityProbeReview&,const Limits& limits={},std::stop_token stop={});
CapacityProbePair verify_capacity_probe_pair(const std::filesystem::path& baseline_package,
    const std::filesystem::path& trial_package,const CombinedProbeRequest& baseline,
    const MemorySession& before,const CapacityProbeReview&,const Limits& limits={},std::stop_token stop={});
// Rebuild exact original-relative raw capacity trial, verify both
// combined packages, verify every archived report against its own run.
// Only equal instrumentation placement and reviewed measurement policy.
ProbeCapacityComparison compare_capacity_probe_sessions(const std::filesystem::path& session_root,
    const std::filesystem::path& baseline_package,const std::filesystem::path& trial_package,
    const CombinedProbeRequest& baseline,const CombinedProbeRequest& trial,
    const Xbe& original,const MemorySession& before,const CapacityProbeReview&,
    View base_ini,View hardware,std::span<const ProbePhaseRun>,
    const Limits& limits={},std::stop_token stop={});
std::string probe_capacity_comparison_json(const ProbeCapacityComparison&);
}
