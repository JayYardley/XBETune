#pragma once
#include "xbt/pool_experiment.hpp"
#include "xbt/arena_dependency.hpp"
namespace xbt {
struct PoolPair {
    Sha256 original{},raw_trial{},baseline{},trial{},plan{};
    std::uint32_t cut_bytes{},writer_va{},state_va{},limit_writer_va{};
};
// Existing baseline is an independently exported metrics diagnostic.
// Session must be the snapshot immediately before the experiment begins.
// The trial reuses the exact baseline workspace, not a second allocator run.
PoolPair export_pool_pair(const std::filesystem::path& baseline_directory,
    const std::filesystem::path& new_trial_directory,const MemorySession& before,
    const PoolReview&,const DiagnosticRequest& baseline_request,const Limits& limits={},std::stop_token stop={});
PoolPair verify_pool_pair(const std::filesystem::path& baseline_directory,
    const std::filesystem::path& trial_directory,const MemorySession& before,
    const PoolReview&,const DiagnosticRequest& baseline_request,const Limits& limits={},std::stop_token stop={});
// Reverify both candidates before mutating the session, and bind the
// instrumented identity (never the raw capacity-patched XBE).
PoolPair begin_pool_pair(MemorySession&,const std::filesystem::path& baseline_directory,
    const std::filesystem::path& trial_directory,const PoolReview&,const DiagnosticRequest&,
    const Limits& limits={},std::stop_token stop={});
struct PairedCapture {
    CaptureProof raw_proof;
    MemoryRun observation;
    Sha256 pair_plan{};
};
// The observation maps the independently reconstructed raw trial source
// back to the original family. raw_proof retains the actual captured source.
// Phase coverage/freshness are explicit local reports, not live attestation.
PairedCapture capture_pool_pair(Monitor&,bool trial,const std::filesystem::path& baseline_directory,
    const std::filesystem::path& trial_directory,const MemorySession& before,
    const PoolReview&,const DiagnosticRequest&,std::string_view expected_console_path,
    const Sha256& run_id,MemoryPhase,bool local_phase_complete,bool fresh_counters,
    const Limits& limits={},std::stop_token stop={});
 // Grouped arena variant: same diagnostic placement and exact two-writer
 // differential verification. Both live scalar instructions are checked.
PoolPair export_arena_pair(const std::filesystem::path& baseline_directory,
    const std::filesystem::path& new_trial_directory,const MemorySession& before,
    const ArenaDependencyReview&,const DiagnosticRequest&,const Limits& limits={},std::stop_token stop={});
PoolPair verify_arena_pair(const std::filesystem::path& baseline_directory,
    const std::filesystem::path& trial_directory,const MemorySession& before,
    const ArenaDependencyReview&,const DiagnosticRequest&,const Limits& limits={},std::stop_token stop={});
PoolPair begin_arena_pair(MemorySession&,const std::filesystem::path& baseline_directory,
    const std::filesystem::path& trial_directory,const ArenaDependencyReview&,const DiagnosticRequest&,
    const Limits& limits={},std::stop_token stop={});
PairedCapture capture_arena_pair(Monitor&,bool trial,const std::filesystem::path& baseline_directory,
    const std::filesystem::path& trial_directory,const MemorySession& before,
    const ArenaDependencyReview&,const DiagnosticRequest&,std::string_view expected_console_path,
    const Sha256& run_id,MemoryPhase,bool local_phase_complete,bool fresh_counters,
    const Limits& limits={},std::stop_token stop={});
}
