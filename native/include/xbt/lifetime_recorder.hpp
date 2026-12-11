#pragma once
#include "xbt/lifetime.hpp"
namespace xbt {
inline constexpr std::uint32_t lifetime_recorder_bytes=4096,lifetime_recorder_capacity=255;
struct RecordedCall {
    std::uint32_t sequence{},call_va{},pointer{},requested_bytes{};
};
struct RecorderSnapshot {
    bool coherent=false,usable=false;
    std::uint32_t faults{};
    std::vector<RecordedCall> calls;
    std::string reason;
};
// Two complete stable, unlocked copies. Sticky faults, invalid sequence,
// reserved words, and nonzero unwritten tail invalidate the observation.
RecorderSnapshot decode_lifetime_recorder(View first,View second);
struct LifetimeBoundary{std::uint32_t first_call_index{};MemoryPhase phase{};};
// Local, explicit phase labels, zero-based event offsets. This does not
// attest start/end, candidate identity, or coverage; caller retains raw proof.
std::vector<LifetimeEvent> label_lifetime_calls(const RecorderSnapshot&,std::span<const LifetimeBoundary>);
struct LifetimeWrapper {
    std::uint32_t call_va{},slot{},wrapper_va{},state_va{},recorder_entry{};
    Bytes original_call,redirect,code;
};
// Build a reviewed standalone wrapper for an exact decoded direct kernel
// import CALL. No writing to XBE or workspace. Entry must be the trusted
// freestanding xbt_lifetime_record payload, placed by a separate installer.
LifetimeWrapper build_lifetime_wrapper(const Xbe&,std::uint32_t call_va,
    std::uint32_t wrapper_va,std::uint32_t state_va,std::uint32_t recorder_entry,
    bool abi_reviewed,const Limits& limits={},std::stop_token stop={});
// Build all discovered sites using one original analysis; 24 maximum.
std::vector<LifetimeWrapper> build_lifetime_wrappers(const Xbe&,std::uint32_t wrapper_base,
    std::uint32_t state_va,std::uint32_t recorder_entry,bool abi_reviewed,const Limits& limits={},std::stop_token stop={},bool ledger=false,std::uint32_t mailbox_va=0);
}
