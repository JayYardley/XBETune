#pragma once
#include "xbt/memory_policy.hpp"
namespace xbt {
// One exact original-relative writer family. No deployment or patch writes.
struct ExperimentRecord {
    CapacityTrial trial;
    Sha256 candidate{};
    std::vector<MemoryRun> runs;
    bool local_compatibility=false;
    bool offline_sampled=false;
    std::vector<Sha256> offline_run_ids;
};
class MemorySession {
public:
    MemorySession(CapacityEvidence, Sha256 baseline, std::vector<MemoryPhase> required);
    const CapacityEvidence& evidence()const noexcept{return evidence_;}
    const Sha256& baseline()const noexcept{return baseline_;}
    const std::vector<MemoryPhase>& phases()const noexcept{return phases_;}
    const std::vector<ExperimentRecord>& records()const noexcept{return records_;}
    CapacityPlan plan()const;
    std::optional<std::uint32_t> next_cut()const;
    // Bind the next cut to an independently generated original-relative plan
    // and exact candidate. This does not generate or authorize machine code.
    void begin(std::uint32_t cut,const Sha256& plan,const Sha256& candidate);
    // Positive conservative memory difference AND explicit local phase
    // compatibility are required to retain a working experiment.
    TrialOutcome complete(const Sha256& candidate,std::vector<MemoryRun> runs,bool local_compatibility);
    void fail(const Sha256& candidate,bool observed_hard_failure);
private:
    friend struct OfflineCampaignAccess;
    CapacityEvidence evidence_;
    Sha256 baseline_;
    std::vector<MemoryPhase> phases_;
    std::vector<ExperimentRecord> records_;
    ExperimentRecord& pending(const Sha256&);
};
// XBTM v1 bounded immutable checkpoint bytes. Caller persists to a fresh
// file; decode requires independently supplied expected evidence and identity.
// Checksum detects accidental corruption, never authenticates a local report.
Bytes encode_memory_session(const MemorySession&);
MemorySession decode_memory_session(View,const CapacityEvidence&,const Sha256& baseline,std::span<const MemoryPhase>);
std::string memory_session_json(const MemorySession&);
}
