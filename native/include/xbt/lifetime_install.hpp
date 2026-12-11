#pragma once
#include "xbt/lifetime_ledger.hpp"
namespace xbt {
struct LifetimeRequest {
    Sha256 source{},payload_hash{};
    Bytes payload_record;
    bool abi_reviewed=false;
    bool ledger=false;
    bool mailbox=false;
};
struct LifetimeInstall {
    Transaction transaction;
    Sha256 original{};
    std::uint32_t state_va{};
    std::vector<LifetimeWrapper> wrappers;
    bool ledger=false;
    std::uint32_t mailbox_va{};
};
// Requalify empty workspace, bind exact reviewed record and automatically
// choose all supported discovered sites, or refuse the entire experiment.
std::vector<Component> lifetime_record_components(const LifetimeRequest&);
LifetimeInstall install_lifetime_recorder(const Xbe& workspace,View receipt,const LifetimeRequest&,
    const Limits& limits={},std::stop_token stop={});
struct LifetimeExport {
    Sha256 source{},candidate{};
    std::uint32_t state_va{};
    std::size_t hook_count{};
    bool ledger=false;
    std::uint32_t mailbox_va{};
};
LifetimeExport export_lifetime_recorder(const std::filesystem::path& original,const std::filesystem::path& new_directory,
    const LifetimeRequest&,const AllocationRunner&,const Limits& limits={},std::stop_token stop={});
LifetimeExport verify_lifetime_recorder(const std::filesystem::path& directory,const LifetimeRequest&,
    const Limits& limits={},std::stop_token stop={});
struct LifetimeCapture {
    LifetimeExport identity;
    RecorderSnapshot snapshot;
    std::optional<LedgerSnapshot> ledger;
};
// Local XBDM only; full backing image hash and all changed live code
// checked before/after two snapshots. No arbitrary memory address input.
LifetimeCapture capture_lifetime_recorder(Monitor&,const std::filesystem::path& directory,
    const LifetimeRequest&,std::string_view expected_console_path,const Limits& limits={},std::stop_token stop={});
std::string lifetime_capture_json(const LifetimeCapture&);
}
