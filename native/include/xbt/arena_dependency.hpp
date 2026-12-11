#pragma once
#include "xbt/arena.hpp"
#include "xbt/memory_session.hpp"
namespace xbt {
struct ArenaDependency {
    std::uint32_t root_call{},size_writer{},pointer_slot{},cursor_slot{},limit_slot{},capacity_bytes{};
    std::uint32_t root_store{},null_branch{},cursor_init{},limit_size_writer{},limit_add{},limit_store{},failure_target{};
    std::vector<std::uint32_t> cursor_stores,unclassified_references,other_capacity_immediates;
    bool structurally_linked=false;
};
struct ArenaDependencies {
    Sha256 source{};
    std::vector<ArenaDependency> groups;
    bool incomplete=false,cancelled=false,truncated=false;
};
ArenaDependencies discover_arena_dependencies(const Xbe&,const Analysis&,std::stop_token stop={});
std::string arena_dependencies_json(const ArenaDependencies&);
struct ArenaDependencyReview {
    ArenaReview arena;
    bool consumers_reviewed=false,writer_closure_reviewed=false,failure_path_reviewed=false;
};
struct ArenaCapacityExperiment {
    Transaction transaction;
    Sha256 plan{};
    std::uint32_t cut_bytes{},new_capacity{};
};
// Explicit reviewed experiment only. No automatic evidence promotion,
// deployment, matched metrics composition or hardware approval.
ArenaCapacityExperiment generate_arena_capacity_experiment(const Xbe&,const MemorySession&,
    const ArenaDependencyReview&,const Limits& limits={},std::stop_token stop={});
}
