#include "xbt/surface_ledger.hpp"
#include <algorithm>
#include <set>
#include <map>
#include <sstream>
namespace xbt {
SurfaceLedgerSnapshot decode_surface_ledger(View a,View b){
    SurfaceLedgerSnapshot r;
    auto fail=[&](const char* why){r.reason=why;return r;};
    if(a.size()!=surface_ledger_bytes||b.size()!=a.size()||!std::equal(a.begin(),a.end(),b.begin()))return fail("Surface snapshots differ");
    if(u32(a,0))return fail("Surface ledger busy");
    r.coherent=true;r.faults=u32(a,4);r.sequence=u32(a,8);r.pending=u32(a,12)!=0;
    if(r.faults||r.pending||u32(a,16)||u32(a,20)||u32(a,24))return fail("Surface ledger fault or incomplete operation");
    auto creations=u32(a,28),failures=u32(a,32),releases=u32(a,36),finals=u32(a,40),live=u32(a,44);
    auto known=u32(a,48),peak=u32(a,52),unknown=u32(a,56),unknown_peak=u32(a,60);
    std::uint64_t sum=0;std::uint32_t n=0,u=0;std::set<std::uint32_t> objects,ids;
    std::map<std::uint32_t,SurfaceSiteUsage> sites;
    for(std::uint32_t i=0;i<surface_ledger_capacity;++i){
        auto at=64u+20u*i;auto p=u32(a,at),bytes=u32(a,at+4),site=u32(a,at+8),seq=u32(a,at+12),reserved=u32(a,at+16);
        if(!p){if(bytes||site||seq||reserved)return fail("Dirty empty surface slot");continue;}
        if(bytes>128u*1024u*1024u||!site||!seq||seq>r.sequence||reserved||!objects.insert(p).second||!ids.insert(seq).second)
            return fail("Invalid live surface slot");
        sum+=bytes;++n;if(!bytes)++u;
        auto& usage=sites[site];usage.creation_site=site;++usage.live_objects;
        if(bytes>0xffffffffu-usage.known_live_bytes)return fail("Surface site total overflow");
        usage.known_live_bytes+=bytes;if(!bytes)++usage.unknown_live_objects;
    }
    if(std::uint64_t(creations)+failures+releases!=r.sequence||finals>releases||finals>creations||
        creations-finals!=live||live!=n||sum!=known||unknown!=u||peak<known||unknown_peak<unknown||
        unknown_peak>surface_ledger_capacity||unknown_peak>creations||(!creations&&(peak||unknown_peak)))
        return fail("Surface ledger totals differ");
    if(!r.sequence)return fail("No completed surface operation observed");
    r.creations=creations;r.failures=failures;r.release_returns=releases;r.final_releases=finals;r.live_count=live;
    r.known_live_bytes=known;r.known_peak_bytes=peak;r.unknown_live=unknown;r.unknown_peak=unknown_peak;
    for(auto& [site,usage]:sites){(void)site;r.live_sites.push_back(usage);}
    r.usable=true;r.reason="Selected outstanding resource objects and nominal bytes; not physical allocations or GPU retirement";return r;
}
bool surface_ledger_progress(const SurfaceLedgerSnapshot& a,const SurfaceLedgerSnapshot& b){
    if(!a.usable||!b.usable||!a.coherent||!b.coherent||a.faults||b.faults||a.pending||b.pending||
        b.sequence<a.sequence||b.creations<a.creations||b.failures<a.failures||b.release_returns<a.release_returns||
        b.final_releases<a.final_releases||b.known_peak_bytes<a.known_peak_bytes||b.unknown_peak<a.unknown_peak)return false;
    return b.sequence!=a.sequence||(b.creations==a.creations&&b.failures==a.failures&&b.release_returns==a.release_returns&&
        b.final_releases==a.final_releases&&b.live_count==a.live_count&&b.known_live_bytes==a.known_live_bytes&&
        b.known_peak_bytes==a.known_peak_bytes&&b.unknown_live==a.unknown_live&&b.unknown_peak==a.unknown_peak&&b.live_sites==a.live_sites);
}
std::string surface_ledger_json(const SurfaceLedgerSnapshot& r){
    std::ostringstream o;o<<"{\"schema\":\"xbetune-native-surface-ledger-v1\",\"coherent\":"<<(r.coherent?"true":"false")
        <<",\"usable\":"<<(r.usable?"true":"false")<<",\"pending\":"<<(r.pending?"true":"false")<<",\"faults\":"<<r.faults
        <<",\"sequence\":"<<r.sequence<<",\"reason\":"<<json_string(r.reason)
        <<",\"physical_memory_measured\":false,\"gpu_retirement_verified\":false,\"complete_coverage_verified\":false,\"patch_authorized\":false";
    if(r.usable)o<<",\"creations\":"<<r.creations<<",\"failures\":"<<r.failures<<",\"release_returns\":"<<r.release_returns
        <<",\"final_releases\":"<<r.final_releases<<",\"live_count\":"<<r.live_count<<",\"known_live_nominal_bytes\":"<<r.known_live_bytes
        <<",\"known_peak_nominal_bytes\":"<<r.known_peak_bytes<<",\"unknown_live_objects\":"<<r.unknown_live<<",\"unknown_peak_objects\":"<<r.unknown_peak;
    o<<'}';return o.str();
}
std::string surface_ledger_details_json(const SurfaceLedgerSnapshot& r){
    auto summary=surface_ledger_json(r);summary.pop_back();
    std::ostringstream o;o<<summary<<",\"live_sites\":[";
    bool comma=false;if(r.usable)for(auto& s:r.live_sites){
        if(comma)o<<',';comma=true;
        o<<"{\"creation_site\":"<<s.creation_site<<",\"live_objects\":"<<s.live_objects
         <<",\"known_live_nominal_bytes\":"<<s.known_live_bytes<<",\"unknown_live_objects\":"<<s.unknown_live_objects<<'}';
    }
    o<<"],\"site_peaks_available\":false}";return o.str();
}
}
