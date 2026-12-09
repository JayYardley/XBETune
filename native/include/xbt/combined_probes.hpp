#pragma once
#include "xbt/lifetime_install.hpp"
#include "xbt/probe_report.hpp"
namespace xbt {
// All requests must identify the same unmodified executable. A single
// arena is supported initially. No legacy modes or silent partial install.
struct CombinedProbeRequest {
    MemoryScope scope;
    std::optional<LifetimeRequest> ledger;
    std::optional<ArenaHighwaterRequest> arena;
    std::optional<DeviceRecordRequest> device;
};
struct ProbeLocation {
    ProbeSpec spec;
    std::uint32_t state_va{},mailbox_va{},mailbox_words{};
    bool operator==(const ProbeLocation&)const=default;
};
struct CombinedProbeInstall {
    Transaction transaction;
    Sha256 original{};
    std::vector<ProbeLocation> locations;
    std::size_t hook_count{};
};
std::vector<Component> combined_probe_components(const CombinedProbeRequest&);
CombinedProbeInstall install_combined_probes(const Xbe& empty_workspace,View receipt,
    const CombinedProbeRequest&,const Limits& limits={},std::stop_token stop={});
struct CombinedProbeExport {
    Sha256 original{},candidate{},experiment{};
    std::vector<ProbeLocation> locations;
    std::size_t hook_count{};
};
CombinedProbeExport export_combined_probes(const std::filesystem::path& original,
    const std::filesystem::path& new_directory,const CombinedProbeRequest&,
    const AllocationRunner&,const Limits& limits={},std::stop_token stop={});
CombinedProbeExport verify_combined_probes(const std::filesystem::path& directory,
    const CombinedProbeRequest&,const Limits& limits={},std::stop_token stop={});
}
