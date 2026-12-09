#pragma once
#include "xbt/memory_session.hpp"
namespace xbt {
// Scope-bound local review of an exact pool size push and its adjacent
// imported call. The review must establish ownership and all consumers;
// this library checks structural evidence, not semantic completeness.
struct PoolReview {
    Sha256 source{};
    std::uint32_t writer_va{},call_va{},ordinal{};
    bool ownership_reviewed=false,consumers_reviewed=false;
};
struct PoolExperiment {
    Transaction transaction;
    Sha256 plan{};
    std::uint32_t cut_bytes{},new_capacity{};
};
// Generate the session's next original-relative standalone candidate.
// Does not mutate the session or authorize deployment. Instrumented pair
// construction is separate; the raw candidate is not a metrics identity.
PoolExperiment generate_pool_experiment(const Xbe&,const MemorySession&,const PoolReview&,
    const Limits& limits={},std::stop_token stop={});
// Fresh directory only. Read back and reconstruct before returning.
void export_pool_experiment(const std::filesystem::path& original,const std::filesystem::path& new_directory,
    const MemorySession&,const PoolReview&,const Limits& limits={},std::stop_token stop={});
PoolExperiment verify_pool_experiment(const std::filesystem::path& directory,const MemorySession&,const PoolReview&,
    const Limits& limits={},std::stop_token stop={});
// Immutable checkpoint directory; no replacement of prior snapshots.
void save_memory_checkpoint(const std::filesystem::path& new_directory,const MemorySession&);
MemorySession load_memory_checkpoint(const std::filesystem::path& directory,const CapacityEvidence&,
    const Sha256& baseline,std::span<const MemoryPhase>);
}
