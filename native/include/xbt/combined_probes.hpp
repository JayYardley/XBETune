#pragma once
#include "xbt/lifetime_install.hpp"
#include "xbt/probe_report.hpp"
#include "xbt/surface_install.hpp"
namespace xbt {
// All requests must identify the same unmodified executable. A single
// arena is supported initially. No legacy modes or silent partial install.
struct ProbeDriverRequest {
    Sha256 payload_hash{},experiment{},run_id{};
    Bytes payload_record;
    std::uint32_t call_va{},target{},stride=4,ticks=128;
    bool context_reviewed=false,enabled=false;
    bool file_delivery=false,passive_io_reviewed=false;
    bool ini_controlled=false;
    std::string ini_name="xbetune.ini";
    bool reusable_run=false;
    std::uint32_t delay_calls=0; // successful driver gate entries before polling
};
struct ProbeDriverLocation {
    std::uint32_t wrapper_va{},state_va{},output_va{},config_va{},entry_va{};
    std::uint32_t delivery_va{};
    bool operator==(const ProbeDriverLocation&)const=default;
};
// Exact filename for a preassigned run; binary reports remain private.
std::string probe_delivery_filename(const Sha256& run_id);
std::string probe_logging_section(const MemoryScope&);
Bytes probe_logging_descriptor(const MemoryScope&,std::string_view ini_name);
struct CombinedProbeRequest {
    MemoryScope scope;
    std::optional<LifetimeRequest> ledger;
    std::optional<ArenaHighwaterRequest> arena;
    std::optional<DeviceRecordRequest> device;
    std::optional<ProbeDriverRequest> driver;
    std::optional<DiagnosticRequest> metrics;
    std::optional<SurfaceRecordRequest> surface;
};
struct ProbeLocation {
    ProbeSpec spec;
    std::uint32_t state_va{},mailbox_va{},mailbox_words{};
    bool retained=false;
    bool operator==(const ProbeLocation&)const=default;
};
struct CombinedProbeInstall {
    Transaction transaction;
    Sha256 original{};
    std::vector<ProbeLocation> locations;
    std::size_t hook_count{};
    std::optional<ProbeDriverLocation> driver;
};
std::vector<Component> combined_probe_components(const CombinedProbeRequest&);
CombinedProbeInstall install_combined_probes(const Xbe& empty_workspace,View receipt,
    const CombinedProbeRequest&,const Limits& limits={},std::stop_token stop={});
struct CombinedProbeExport {
    Sha256 original{},candidate{},experiment{};
    std::vector<ProbeLocation> locations;
    std::size_t hook_count{};
    std::optional<ProbeDriverLocation> driver;
};
CombinedProbeExport export_combined_probes(const std::filesystem::path& original,
    const std::filesystem::path& new_directory,const CombinedProbeRequest&,
    const AllocationRunner&,const Limits& limits={},std::stop_token stop={});
CombinedProbeExport verify_combined_probes(const std::filesystem::path& directory,
    const CombinedProbeRequest&,const Limits& limits={},std::stop_token stop={});
// Reconstruct package from independent review and exact local artifact
// hashes before binding a run. Wire IDs are not runtime attestation.
ProbeContract combined_report_contract(const std::filesystem::path& directory,
    const CombinedProbeRequest&,const Xbe& original,View ini,View hardware,
    const Sha256& run_id,const Limits& limits={},std::stop_token stop={});
// Retrieve exactly the one-shot report from a locally accessible E root
// (mounted Xbox storage, exported HDD directory, or copied report folder).
// Read-only; no directory search, FTP, deletion, or arbitrary path fallback.
ProbeReport retrieve_combined_report(const std::filesystem::path& partition_root,
    const std::filesystem::path& package,const CombinedProbeRequest&,
    const Xbe& original,View ini,View hardware,const Limits& limits={},std::stop_token stop={});
// Exact base config stays bound to the verified package. A fresh
// deployment config is generated without mutating it or the executable.
struct PreparedProbeRun {
    ProbeContract contract;
    Bytes ini;
    std::string ini_name,report_filename;
    Sha256 package_manifest{};
};
PreparedProbeRun prepare_combined_run(const std::filesystem::path& package,const CombinedProbeRequest&,
    const Xbe& original,View base_ini,View hardware,const Sha256& run_id,const Limits& limits={},std::stop_token stop={});
ProbeReport retrieve_prepared_run(const std::filesystem::path& root,const std::filesystem::path& package,
    const CombinedProbeRequest&,const Xbe& original,View base_ini,View hardware,const Sha256& run_id,
    const Limits& limits={},std::stop_token stop={});
struct CombinedReportHistory {
    ProbeContract contract;
    std::vector<ProbeReport> reports;
    std::vector<std::uint32_t> last_generations;
    std::size_t unavailable_rows{};
};
// Ordered offline imports, maximum 128, exact XBR2 only. Missing rows
// do not reset a site's last generation. Gaps remain legal, never proof
// of continuous coverage or a completed phase.
CombinedReportHistory import_combined_reports(const ProbeContract&,
    std::span<const std::filesystem::path> ordered_reports,std::stop_token stop={});
}
