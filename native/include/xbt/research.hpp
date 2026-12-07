#pragma once
#include "xbt/analysis.hpp"
namespace xbt {
struct SectionInventory{
    std::uint32_t va{},mapped_bytes{},zero_fill_bytes{},raw_padding_bytes{};
    std::size_t decoded_bytes{},instruction_count{};
    bool executable{},preloaded{},digest_matches{};
};
struct Research{
    Sha256 source{};
    std::vector<SectionInventory> sections;
    std::size_t direct_calls{},branch_refs{},memory_refs{},literal_refs{},kernel_refs{};
    std::size_t unresolved_transfers{},decode_failures{},overlaps{},unmapped_targets{};
    std::size_t function_leads{},partial_functions{};
    bool cancelled=false,analysis_incomplete=false;
};
// Independent read-only passes share one immutable analysis. Parallel mode
// uses at most two worker threads plus the calling thread.
Research research(const Xbe&,const Analysis&,bool parallel=true,std::stop_token stop={});
std::string research_json(const Research&);
}
