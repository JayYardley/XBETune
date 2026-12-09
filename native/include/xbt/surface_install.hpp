#pragma once
#include "xbt/surface_ledger.hpp"
#include "xbt/allocator.hpp"
#include "xbt/payload.hpp"
namespace xbt {
enum class SurfaceHookKind:std::uint32_t {tick=0,create=1,release=3,boundary=5,initial_device=6,texture=7};
struct SurfaceHookSite {
    SurfaceHookKind kind{};
    std::uint32_t call_va{},target{},slot{},width{},height{},format{},nominal_bytes{};
    std::uint32_t levels{},usage{},pool{};
    bool operator==(const SurfaceHookSite&)const=default;
};
// Static leads only, never an inferred ownership or ABI approval.
// Requires complete recognized conventional calls for selected resources.
std::vector<SurfaceHookSite> discover_surface_hooks(const Xbe&,const SymbolScan&,
    std::uint32_t tick_call,std::uint32_t tick_target,const Limits& limits={},std::stop_token stop={});
struct SurfaceRecordRequest {
    SymbolScan symbols;
    Sha256 payload_hash{};
    Bytes payload_record;
    std::vector<SurfaceHookSite> sites;
    bool abi_reviewed=false,integer_context_reviewed=false,ownership_reviewed=false,
        output_read_reviewed=false,lifecycle_reviewed=false,tick_reviewed=false;
};
struct SurfaceHook {
    SurfaceHookSite site;
    std::uint32_t wrapper_va{};
    Bytes code,redirect;
};
struct SurfaceRecordInstall {
    Transaction transaction;
    Sha256 original{};
    std::uint32_t state_va{},mailbox_va{},payload_entry{};
    std::vector<SurfaceHook> hooks;
};
Sha256 surface_request_identity(const SurfaceRecordRequest&);
std::vector<Component> surface_record_components(const SurfaceRecordRequest&);
SurfaceRecordInstall install_surface_recorder(const Xbe& empty_workspace,View receipt,
    const SurfaceRecordRequest&,const Limits& limits={},std::stop_token stop={});
}
