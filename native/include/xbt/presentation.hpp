#pragma once
#include "xbt/diagnostic.hpp"
#include <chrono>
#include <string_view>
namespace xbt {
inline constexpr std::string_view symbol_revision="20eced544726f5558c5a408458f38a086cc4e543";
struct SymbolMatch{std::uint32_t va{},build{};std::string library,name;};
struct SymbolScan{Sha256 source{},helper{};std::vector<SymbolMatch> symbols;};
// Strict protocol from pinned local helper; a completed scan is not semantic proof.
SymbolScan parse_symbol_scan(const Sha256& source,const Sha256& helper,std::string_view output);
SymbolScan windows_symbol_scan(const Xbe&,const std::filesystem::path& trusted_helper,
    std::chrono::milliseconds timeout=std::chrono::seconds(90),std::stop_token stop={});
struct PresentationLead{
    std::uint32_t target{};
    std::string name;
    std::vector<std::uint32_t> calls;
};
struct PresentationResearch{
    Sha256 source{};
    std::vector<PresentationLead> leads;
    std::vector<std::string> blockers;
    bool cancelled=false;
};
// Read-only: source-bound exact named direct E8 leads, not automatic approval.
PresentationResearch discover_presentation(const Xbe&,const SymbolScan&,
    const Limits& limits={},std::stop_token stop={});
std::string presentation_json(const PresentationResearch&);
// Experimental export. Reconstruct original and storage identity on readback.
// New directory only, no implicit deployment.
struct DiagnosticExport{Sha256 source{},workspace{},candidate{};std::uint32_t state_va{},state_bytes{};};
DiagnosticExport export_diagnostic(const std::filesystem::path& original,
    const std::filesystem::path& new_directory,const DiagnosticRequest&,
    const AllocationRunner&,const Limits& limits={},std::stop_token stop={});
DiagnosticExport verify_diagnostic_export(const std::filesystem::path& directory);
}
