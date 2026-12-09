#pragma once
#include "xbt/heap_discovery.hpp"
#include "xbt/memory_policy.hpp"
namespace xbt {
struct ArenaAnchor {
    std::uint32_t pointer_slot{};
    std::vector<std::uint32_t> allocation_calls,release_calls;
    std::size_t other_references{};
    bool matching_family=false,ambiguous=false;
};
struct CursorLead {
    std::uint32_t cursor_slot{},limit_slot{},load_va{},add_va{},compare_va{},branch_va{},store_va{};
    // Unsigned compare/branch pattern only. Not proof of wrap safety,
    // pointer ownership, allocator semantics or a complete writer set.
};
struct ArenaDiscovery {
    Sha256 source{};
    std::vector<ArenaAnchor> anchors;
    std::vector<CursorLead> cursors;
    bool incomplete=false,cancelled=false,truncated=false;
};
ArenaDiscovery discover_arenas(const Xbe&,const Analysis&,std::stop_token stop={});
std::string arena_discovery_json(const ArenaDiscovery&);
// Explicit local review binds a root allocation and a pointer-valued
// bump cursor/limit pair. No inferred association of unrelated globals.
struct ArenaReview {
    MemoryScope scope;
    std::uint32_t root_call{},pointer_slot{},cursor_slot{},limit_slot{},capacity_bytes{};
    bool pointer_semantics_reviewed=false;
};
struct ArenaObservation {
    Sha256 candidate{},run_id{};
    MemoryPhase phase{};
    std::uint32_t sequence{},base{},cursor{},limit{};
    bool stable=false;
};
struct ArenaPhaseSummary {
    MemoryPhase phase{};
    std::uint32_t sampled_peak_bytes{},samples{},independent_runs{};
};
struct ArenaOccupancy {
    bool usable=false;
    std::uint32_t capacity_bytes{},sampled_peak_bytes{};
    std::vector<ArenaPhaseSummary> phases;
    std::string reason;
};
// Samples establish a lower bound on peak occupied address span, not
// a maximum or safe reduction. Does not emit CapacityEvidence.
ArenaOccupancy summarize_arena_samples(const Xbe&,const ArenaReview&,std::span<const ArenaObservation>,
    std::span<const MemoryPhase> required,const Limits& limits={},std::stop_token stop={});
std::string arena_occupancy_json(const ArenaOccupancy&);
}
