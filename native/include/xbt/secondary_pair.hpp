#pragma once
#include "xbt/probe_comparison.hpp"
#include "xbt/secondary_format.hpp"
#include "xbt/secondary_resize.hpp"
namespace xbt {
struct SecondaryProbePair {
    CombinedProbeRequest trial_request;
    CombinedProbeExport baseline,trial;
    Sha256 raw_trial{},format_plan{},pair_id{};
};
SecondaryProbePair export_secondary_probe_pair(const std::filesystem::path& baseline_package,
    const std::filesystem::path& new_trial_package,const CombinedProbeRequest&,
    const SecondaryFormatReview&,const Limits& limits={},std::stop_token stop={});
SecondaryProbePair verify_secondary_probe_pair(const std::filesystem::path& baseline_package,
    const std::filesystem::path& trial_package,const CombinedProbeRequest&,
    const SecondaryFormatReview&,const Limits& limits={},std::stop_token stop={});
struct SecondaryResizeProbePair {
    CombinedProbeRequest trial_request;
    CombinedProbeExport baseline,trial;
    Sha256 raw_trial{},resize_plan{},pair_id{};
};
SecondaryResizeProbePair export_secondary_resize_pair(const std::filesystem::path& baseline_package,
    const std::filesystem::path& new_trial_package,const CombinedProbeRequest&,
    const SecondaryResizeReview&,const Limits& limits={},std::stop_token stop={});
SecondaryResizeProbePair verify_secondary_resize_pair(const std::filesystem::path& baseline_package,
    const std::filesystem::path& trial_package,const CombinedProbeRequest&,
    const SecondaryResizeReview&,const Limits& limits={},std::stop_token stop={});
struct SecondarySiteComparison {
    MemoryPhase phase{};
    std::uint32_t site{},live_objects{};
    std::uint64_t nominal_live_saving{};
};
struct SecondaryProbeComparison {
    Sha256 pair_id{},candidate{};
    ProbeCapacityComparison measurements;
    std::vector<SecondarySiteComparison> sites;
    bool matching_live_inventory=false,retain_for_experiment=false;
    std::string reason;
};
// One-shot snapshots must show the same nonzero selected live-object
// counts in every run of each required phase, with expected nominal
// sizes. This is not independently observed GPU format or residency.
SecondaryProbeComparison compare_secondary_probe_sessions(const std::filesystem::path& session_root,
    const std::filesystem::path& baseline_package,const std::filesystem::path& trial_package,
    const CombinedProbeRequest&,const Xbe& original,const SecondaryFormatReview&,
    View base_ini,View hardware,std::span<const ProbePhaseRun>,std::span<const MemoryPhase>,
    bool local_qualification_reviewed,const Limits& limits={},std::stop_token stop={});
// In addition to selected sites, require unchanged outstanding resource
// inventory at every other site within each compared phase. Still not
// an independent measurement of effective dimensions or GPU state.
SecondaryProbeComparison compare_secondary_resize_sessions(const std::filesystem::path& session_root,
    const std::filesystem::path& baseline_package,const std::filesystem::path& trial_package,
    const CombinedProbeRequest&,const Xbe& original,const SecondaryResizeReview&,
    View base_ini,View hardware,std::span<const ProbePhaseRun>,std::span<const MemoryPhase>,
    bool local_qualification_reviewed,const Limits& limits={},std::stop_token stop={});
std::string secondary_probe_comparison_json(const SecondaryProbeComparison&);
}
