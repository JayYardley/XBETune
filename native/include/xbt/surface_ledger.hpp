#pragma once
#include "xbt/graphics.hpp"
namespace xbt {
inline constexpr std::uint32_t surface_ledger_bytes=1024,surface_ledger_capacity=48;
struct SurfaceSiteUsage{
    std::uint32_t creation_site{},live_objects{},known_live_bytes{},unknown_live_objects{};
    bool operator==(const SurfaceSiteUsage&)const=default;
};
struct SurfaceLedgerSnapshot{
    bool coherent=false,usable=false,pending=false;
    std::uint32_t faults{},sequence{},creations{},failures{},release_returns{},final_releases{},live_count{};
    std::uint32_t known_live_bytes{},known_peak_bytes{},unknown_live{},unknown_peak{};
    std::string reason;
    std::vector<SurfaceSiteUsage> live_sites;
};
SurfaceLedgerSnapshot decode_surface_ledger(View first,View second);
bool surface_ledger_progress(const SurfaceLedgerSnapshot&,const SurfaceLedgerSnapshot&);
std::string surface_ledger_json(const SurfaceLedgerSnapshot&);
std::string surface_ledger_details_json(const SurfaceLedgerSnapshot&);
}
