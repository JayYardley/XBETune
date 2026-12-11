#include "xbt/lifetime.hpp"
#include <algorithm>
#include <map>
#include <set>
#include <sstream>
namespace xbt {
namespace {
constexpr std::size_t max_events=262144,max_live=65536,max_sites=8192;
constexpr std::uint32_t max_request=128u*1024u*1024u;
bool nz(const Sha256& h){return std::any_of(h.begin(),h.end(),[](auto n){return n!=0;});}
bool phase_ok(MemoryPhase p){return p==MemoryPhase::menu||p==MemoryPhase::gameplay||p==MemoryPhase::transition||p==MemoryPhase::movie;}
bool is_free(AllocationKind k){return k==AllocationKind::pool_release||k==AllocationKind::contiguous_release;}
bool is_contiguous(AllocationKind k){return k==AllocationKind::contiguous||k==AllocationKind::contiguous_ex||k==AllocationKind::contiguous_release;}
struct Block{std::uint32_t bytes;bool contiguous;};
void peak(LifetimeTotals& t){t.peak_requested=std::max(t.peak_requested,t.live_requested);}
void carry(LifetimeTotals& phase,const LifetimeTotals& total){
    phase.live_requested=total.live_requested;phase.live_count=total.live_count;peak(phase);
}
}
LifetimeReport analyze_lifetimes(const Xbe& x,const MemoryScope& expected,const LifetimeTrace& trace,
        std::span<const MemoryPhase> required,const Limits& limits,std::stop_token stop){
    LifetimeReport r;r.source=expected.source;r.candidate=x.hash();r.run_id=trace.run_id;
    auto fail=[&](const char* msg){r.reason=msg;r.usable=false;return r;};
    // Current importer is for original-source traces only. Expanded or
    // diagnostic candidates require a separately verified lineage adapter.
    if(trace.scope!=expected||x.hash()!=expected.source||trace.candidate!=x.hash()||
        !nz(expected.hardware_profile)||!nz(expected.configuration)||!nz(trace.run_id)||
        expected.relative_xbe.empty()||expected.relative_xbe.size()>1024||
        !expected.relative_xbe.ends_with(".xbe"))return fail("Trace identity differs");
    if(!trace.empty_at_start||!trace.closed_capture||trace.dropped_events)
        return fail("Missing start/end or dropped events");
    if(trace.events.empty()||trace.events.size()>max_events||trace.observed_sites.empty()||
        trace.observed_sites.size()>max_sites||required.empty()||required.size()>4)
        return fail("Trace bounds invalid");
    std::set<MemoryPhase> needed,visited;
    for(auto p:required)if(!phase_ok(p)||!needed.insert(p).second)return fail("Invalid required phase");
    if(!needed.contains(MemoryPhase::menu)||!needed.contains(MemoryPhase::gameplay)||!needed.contains(MemoryPhase::transition))
        return fail("Menu, gameplay and transition phases required");
    auto d=discover_heaps(x,analyze(x,limits,stop),stop);
    if(d.cancelled||d.truncated||d.analysis_incomplete||stop.stop_requested())
        return fail("Discovery incomplete");
    std::map<std::uint32_t,AllocationKind> sites;
    for(auto& a:d.allocations)if(a.preloaded)sites.emplace(a.call_va,a.kind);
    for(auto& a:d.releases)if(a.preloaded)sites.emplace(a.call_va,a.kind);
    std::set<std::uint32_t> declared;
    bool has_pool_alloc=false,has_pool_free=false,has_contig_alloc=false,has_contig_free=false;
    for(auto va:trace.observed_sites){
        auto i=sites.find(va);
        if(i==sites.end()||!declared.insert(va).second)return fail("Unknown or repeated observed site");
        if(is_contiguous(i->second)){
            if(is_free(i->second))has_contig_free=true;else has_contig_alloc=true;
        }else if(is_free(i->second))has_pool_free=true;else has_pool_alloc=true;
    }
    if(has_pool_alloc!=has_pool_free||has_contig_alloc!=has_contig_free||(!has_pool_alloc&&!has_contig_alloc))
        return fail("Observed family missing allocation or release");
    // Partial site coverage remains research only, even if observed events
    // balance. Hidden call sites may own or release the same pointers.
    r.all_discovered_sites=declared.size()==d.allocation_count+d.release_count;
    if(!r.all_discovered_sites)return fail("Not all discovered allocation/release sites observed");
    std::map<std::uint32_t,Block> live;
    std::optional<MemoryPhase> active;
    std::map<MemoryPhase,std::size_t> phase_index;
    std::uint32_t expected_sequence=1;
    for(auto& e:trace.events){
        if(stop.stop_requested())return fail("Lifetime analysis cancelled");
        if(e.sequence!=expected_sequence++)return fail("Missing, repeated or out-of-order event");
        if(!needed.contains(e.phase))return fail("Unexpected phase");
        if(e.phase_marker){
            if(e.call_va||e.pointer||e.requested_bytes)return fail("Invalid phase marker");
            active=e.phase;visited.insert(e.phase);
            auto [i,inserted]=phase_index.emplace(e.phase,r.phases.size());
            if(inserted)r.phases.push_back({e.phase,{},{}});
            auto& p=r.phases[i->second];carry(p.pool,r.pool);carry(p.contiguous,r.contiguous);
            continue;
        }
        if(!active||*active!=e.phase||!declared.contains(e.call_va))return fail("Event outside declared phase or site");
        auto k=sites.at(e.call_va);bool contiguous=is_contiguous(k);
        auto& t=contiguous?r.contiguous:r.pool;
        auto& phase=r.phases[phase_index.at(e.phase)];
        auto& pt=contiguous?phase.contiguous:phase.pool;
        if(is_free(k)){
            if(e.requested_bytes||!e.pointer)return fail("Invalid release event");
            auto it=live.find(e.pointer);
            if(it==live.end()||it->second.contiguous!=contiguous)return fail("Unmatched or wrong-family release");
            auto n=it->second.bytes;
            if(t.live_requested<n||!t.live_count)return fail("Ledger underflow");
            t.live_requested-=n;--t.live_count;++t.releases;++pt.releases;live.erase(it);
        }else{
            if(!e.requested_bytes||e.requested_bytes>max_request)return fail("Unknown or invalid request size");
            if(!e.pointer){++t.failures;++pt.failures;continue;}
            if(live.size()>=max_live||live.contains(e.pointer))return fail("Duplicate pointer or ledger capacity exceeded");
            // Do not assume allocator overhead, page commitment, or
            // internal suballocation occupancy from a requested byte size.
            live.emplace(e.pointer,Block{e.requested_bytes,contiguous});
            t.live_requested+=e.requested_bytes;++t.live_count;++t.allocations;++pt.allocations;peak(t);
        }
        carry(pt,t);
    }
    if(visited!=needed)return fail("Required phase coverage missing");
    // A phase marker alone is not evidence of activity or completed tests.
    for(auto& p:r.phases)
        if(!(p.pool.allocations||p.pool.releases||p.pool.failures||p.contiguous.allocations||p.contiguous.releases||p.contiguous.failures))
            return fail("Phase has no observed allocation activity");
    r.usable=true;r.reason="Scoped completed-call requested-byte accounting; no internal arena or physical savings proof";return r;
}
std::string lifetime_json(const LifetimeReport& r){
    std::ostringstream o;
    o<<"{\"schema\":\"xbetune-native-lifetime-v1\",\"source_sha256\":\""<<hex(r.source)
     <<"\",\"candidate_sha256\":\""<<hex(r.candidate)<<"\",\"run_id\":\""<<hex(r.run_id)
     <<"\",\"usable\":"<<(r.usable?"true":"false")<<",\"all_discovered_sites\":"<<(r.all_discovered_sites?"true":"false")
     <<",\"reason\":"<<json_string(r.reason)<<",\"physical_memory_measured\":false,\"arena_occupancy_verified\":false,\"patch_authorized\":false";
    auto totals=[&](const LifetimeTotals& t){o<<"{\"live_requested_bytes\":"<<t.live_requested<<",\"peak_requested_bytes\":"<<t.peak_requested
        <<",\"live_count\":"<<t.live_count<<",\"allocations\":"<<t.allocations<<",\"releases\":"<<t.releases<<",\"failures\":"<<t.failures<<'}';};
    if(r.usable){
        o<<",\"pool\":";totals(r.pool);o<<",\"contiguous\":";totals(r.contiguous);
        o<<",\"phases\":[";bool comma=false;for(auto& p:r.phases){if(comma)o<<',';comma=true;
            o<<"{\"phase\":"<<static_cast<unsigned>(p.phase)<<",\"pool\":";totals(p.pool);o<<",\"contiguous\":";totals(p.contiguous);o<<'}';}o<<']';
    }
    o<<'}';return o.str();
}
}
