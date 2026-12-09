#pragma once
#include "xbt/payload.hpp"
namespace xbt {
constexpr std::uint32_t metrics_state_bytes=200;
enum class DiagnosticMode{counter,metrics};
struct DiagnosticRequest{
    Sha256 original_source{};
    std::vector<std::uint32_t> calls;
    std::uint32_t original_target{};
    std::string wrapper_component,state_component,payload_component;
    DiagnosticMode mode=DiagnosticMode::counter;
    // Explicit local experimental review; no automatic hook discovery yet.
    bool reviewed=false,fx_context_reviewed=false;
    Bytes payload_record;
    Sha256 expected_record_hash{};
    bool mailbox=false;
};
struct DiagnosticResult{
    Transaction transaction;
    std::uint32_t wrapper_va{},state_va{},payload_entry{},state_bytes{},original_target{};
    std::vector<std::uint32_t> calls;
    std::uint32_t mailbox_va{};
};
// Requalifies an empty workspace. Generates exact direct-call redirects
// and a tail-jump wrapper. No guessed imports, no display writes.
// Structural result only, not evidence of guest boot or safe execution.
DiagnosticResult install_diagnostic(const Xbe& workspace,View workspace_receipt,
    const DiagnosticRequest&,const Limits& limits={},std::stop_token stop={});
struct MetricsMemoryCategories{
    std::uint32_t committed_pages{},reserved_pages{},cache_pages{},pool_pages{},stack_pages{},image_pages{};
};
struct MetricsSnapshot{
    std::uint32_t entries{},updates{},samples{},total_pages{},free_pages{},minimum_free_pages{};
    std::optional<std::uint32_t> calls_per_second,interval_ms;
    bool initialized{},memory_valid{};
    std::optional<MetricsMemoryCategories> categories;
    std::array<std::optional<std::uint32_t>,24> interval_history_ms{};
};
// Two identical unlocked records required. Counters are call entries,
// not independently verified presented frames.
std::optional<MetricsSnapshot> coherent_metrics(View first,View second);
}
