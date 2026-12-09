#pragma once
#include "xbt/monitor.hpp"
namespace xbt {
inline constexpr std::uint32_t memory_page_bytes=4096, minimum_capacity_cut=256*1024;
enum class MemoryPhase { menu, gameplay, transition, movie };
enum class TrialOutcome { pending, works, failed, inconclusive };
// Local experiment identity. Path is the canonical per-game relative XBE
// identity from the caller, not a filename inferred from the console.
struct MemoryScope {
    Sha256 source{}, hardware_profile{}, configuration{};
    std::string relative_xbe;
    bool operator==(const MemoryScope&)const=default;
};
struct CapacityEvidence {
    MemoryScope scope;
    std::uint32_t writer_va{},original_bytes{},observed_peak_bytes{},reserve_bytes{};
    bool all_writers_observed=false,complete_phase_coverage=false,exact_capacity_consumer=false;
};
struct CapacityTrial {
    MemoryScope scope;
    std::uint32_t writer_va{},original_bytes{},cut_bytes{};
    TrialOutcome outcome=TrialOutcome::pending;
    Sha256 plan{};
};
struct CapacityPlan {
    std::vector<std::uint32_t> cuts;
    std::uint32_t retained_cut{},failed_bound{};
    bool evidence_complete=false;
};
// Only suggests original-relative capacity cuts; never creates patch bytes.
CapacityPlan plan_capacity(const CapacityEvidence&,std::span<const CapacityTrial>);
struct MemoryRun {
    MemoryScope scope;
    Sha256 candidate{},run_id{};
    MemoryPhase phase=MemoryPhase::gameplay;
    CaptureProof capture;
    bool local_phase_complete=false, fresh_counters=false;
};
struct MemoryComparison {
    bool comparable=false;
    std::int64_t conservative_gain_bytes{};
    std::uint32_t baseline_min_pages{},trial_min_pages{},matched_phases{};
    std::string reason;
};
// Requires two independent fresh runs per requested phase and exact
// candidate/scope pairing. Uses worst trial vs best baseline minimum.
// Local observations only: no physical reclaim or HD authorization.
MemoryComparison compare_memory(const MemoryScope&,const Sha256& baseline,
    const Sha256& trial,std::span<const MemoryRun>,std::span<const MemoryPhase> required);
std::string memory_comparison_json(const MemoryComparison&);
}
