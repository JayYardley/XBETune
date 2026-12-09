#pragma once
#include "xbt/probe_comparison.hpp"
namespace xbt {
// Each step refers to an independently sealed trial package generated
// against the preceding replay state. No implicit filesystem search.
// Hard failure is an explicit local observation, not inferred from a
// missing report. Review flags are assertions, not runtime attestation.
struct OfflineCapacityStep {
    std::filesystem::path trial_package;
    std::vector<ProbePhaseRun> runs;
    bool local_qualification_reviewed=false;
    bool local_hard_failure=false;
};
struct OfflineCapacityDecision {
    Sha256 pair_id{},candidate{};
    std::uint32_t cut_bytes{};
    TrialOutcome outcome=TrialOutcome::inconclusive;
    ProbeCapacityComparison comparison;
    std::string reason;
};
struct OfflineCapacityCampaign {
    MemorySession planning;
    std::vector<OfflineCapacityDecision> decisions;
    std::optional<Sha256> retained_experiment;
};
// Replay from a fresh reviewed planning session. All packages and
// collected reports are reconstructed again. Distinct run IDs across
// the entire campaign; no mixing with legacy capture proof/checkpoints.
// Retention is for further experiments only, never release or HD approval.
OfflineCapacityCampaign replay_offline_capacity(const std::filesystem::path& session_root,
    const std::filesystem::path& baseline_package,const CombinedProbeRequest&,
    const Xbe& original,const CapacityEvidence&,std::span<const MemoryPhase>,
    const CapacityProbeReview&,View base_ini,View hardware,std::span<const OfflineCapacityStep>,
    const Limits& limits={},std::stop_token stop={});
std::string offline_capacity_json(const OfflineCapacityCampaign&);
}
