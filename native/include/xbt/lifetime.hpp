#pragma once
#include "xbt/heap_discovery.hpp"
#include "xbt/memory_policy.hpp"
namespace xbt {
// Events represent completed calls in observed order, not call entries.
// Pointer zero on allocation means failure. No pointer data leaves local
// workspace through the aggregate JSON report.
struct LifetimeEvent {
    std::uint32_t sequence{},call_va{},pointer{},requested_bytes{};
    MemoryPhase phase=MemoryPhase::menu;
    bool phase_marker=false;
};
struct LifetimeTrace {
    MemoryScope scope;
    Sha256 candidate{},run_id{};
    // Must describe exact decoded sites instrumented on this candidate.
    std::vector<std::uint32_t> observed_sites;
    std::vector<LifetimeEvent> events;
    bool empty_at_start=false,closed_capture=false;
    std::uint32_t dropped_events{};
};
struct LifetimeTotals {
    std::uint64_t live_requested{},peak_requested{};
    std::uint32_t live_count{},allocations{},releases{},failures{};
};
struct LifetimePhase {
    MemoryPhase phase{};
    LifetimeTotals pool,contiguous;
};
struct LifetimeReport {
    Sha256 source{},candidate{},run_id{};
    LifetimeTotals pool,contiguous;
    std::vector<LifetimePhase> phases;
    bool usable=false,all_discovered_sites=false;
    std::string reason;
};
// Rebuild discovery from exact candidate bytes. Scope is supplied
// independently; raw trace metadata is not authenticated runtime proof.
// Never infer internal arena occupancy or physical reclamation from requests.
LifetimeReport analyze_lifetimes(const Xbe& candidate,const MemoryScope& expected,
    const LifetimeTrace&,std::span<const MemoryPhase> required,const Limits& limits={},std::stop_token stop={});
std::string lifetime_json(const LifetimeReport&);
}
