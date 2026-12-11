#pragma once
#include "xbt/analysis.hpp"
namespace xbt {
enum class AllocationKind { pool, tagged_pool, contiguous, contiguous_ex, pool_release, contiguous_release };
enum class SizeKind { unknown, immediate_push, register_immediate, global_load };
struct HeapLead {
    std::uint32_t call_va{},slot{},ordinal{},thunk_va{};
    AllocationKind kind{};
    SizeKind size_kind=SizeKind::unknown;
    std::uint32_t argument_va{},writer_va{},global_va{};
    std::optional<std::uint32_t> nominal_bytes;
    bool preloaded=false,local_flow_clear=false;
    bool reviewable_direct_push=false;
};
struct GlobalCapacityLead {
    std::uint32_t va{};
    std::optional<std::uint32_t> initial_bytes;
    std::vector<std::uint32_t> constant_writers;
    std::optional<std::uint32_t> constant_bytes;
    std::size_t decoded_references{},other_references{};
    bool conflicting_constants=false,reference_budget_exhausted=false;
};
struct HeapDiscovery {
    Sha256 source{};
    std::vector<HeapLead> allocations,releases;
    std::vector<GlobalCapacityLead> globals;
    std::size_t allocation_count{},release_count{},unknown_size_count{};
    bool cancelled=false,truncated=false,analysis_incomplete=false;
};
// Read-only, bounded research. Does not prove ownership, peak usage,
// calling semantics of arbitrary wrappers, or authorize a capacity edit.
HeapDiscovery discover_heaps(const Xbe&,const Analysis&,std::stop_token stop={});
std::string heap_discovery_json(const HeapDiscovery&);
}
