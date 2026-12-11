#pragma once
#include "xbt/probe_comparison.hpp"
#include "xbt/display_experiment.hpp"
namespace xbt {
struct DisplayProbePair {
    CombinedProbeRequest trial_request;
    CombinedProbeExport baseline,trial;
    Sha256 raw_trial{},display_plan{},pair_id{};
    std::uint64_t minimum_nominal_saving{};
};
// Same qualified workspace, independently reconstructed original-relative
// graphics reduction, same instrumentation and a distinct experiment ID.
DisplayProbePair export_display_probe_pair(const std::filesystem::path& baseline_package,
    const std::filesystem::path& new_trial_package,const CombinedProbeRequest&,
    const DisplayReductionReview&,const Limits& limits={},std::stop_token stop={});
DisplayProbePair verify_display_probe_pair(const std::filesystem::path& baseline_package,
    const std::filesystem::path& trial_package,const CombinedProbeRequest&,
    const DisplayReductionReview&,const Limits& limits={},std::stop_token stop={});
struct DisplayProbeComparison {
    Sha256 pair_id{},candidate{};
    ProbeCapacityComparison measurements;
    DisplayObservation requests;
    std::uint64_t minimum_nominal_saving{};
    bool retain_for_experiment=false;
    std::string reason;
};
// Independently reconstruct both packages and every archived run.
// Retention is experimental only; require observed request values,
// completed successful device calls, all selected recorders usable,
// compatible local tests and positive conservative sampled gain.
DisplayProbeComparison compare_display_probe_sessions(const std::filesystem::path& session_root,
    const std::filesystem::path& baseline_package,const std::filesystem::path& trial_package,
    const CombinedProbeRequest&,const Xbe& original,const DisplayReductionReview&,
    View base_ini,View hardware,std::span<const ProbePhaseRun>,std::span<const MemoryPhase>,
    bool local_qualification_reviewed,const Limits& limits={},std::stop_token stop={});
std::string display_probe_comparison_json(const DisplayProbeComparison&);
}
