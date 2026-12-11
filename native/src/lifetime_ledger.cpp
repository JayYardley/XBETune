#include "xbt/lifetime_ledger.hpp"
#include <algorithm>
#include <set>
#include <sstream>
namespace xbt {
LedgerSnapshot decode_lifetime_ledger(View a,View b){
    LedgerSnapshot r;
    auto fail=[&](const char* why){r.reason=why;r.pool={};r.contiguous={};return r;};
    if(a.size()!=lifetime_recorder_bytes||b.size()!=a.size()||!std::equal(a.begin(),a.end(),b.begin()))return fail("Ledger snapshots differ");
    if(u32(a,0))return fail("Ledger busy");
    r.coherent=true;r.faults=u32(a,4);r.sequence=u32(a,8);
    if(r.faults||u32(a,12))return fail("Ledger fault or invalid reserved word");
    auto totals=[&](std::size_t at){
        LifetimeTotals t;t.live_count=u32(a,at);t.live_requested=u32(a,at+4);t.peak_requested=u32(a,at+8);
        t.allocations=u32(a,at+12);t.failures=u32(a,at+16);t.releases=u32(a,at+20);return t;
    };
    r.pool=totals(16);r.contiguous=totals(40);
    std::set<std::uint32_t> pointers;std::uint64_t bytes[2]{};std::uint32_t counts[2]{};
    for(std::uint32_t i=0;i<ledger_capacity;++i){
        auto at=64u+12u*i;auto ptr=u32(a,at),n=u32(a,at+4),family=u32(a,at+8);
        if(!ptr){if(n||family)return fail("Dirty empty ledger slot");continue;}
        if(!n||n>128u*1024u*1024u||(family!=1&&family!=2)||!pointers.insert(ptr).second)return fail("Invalid live ledger slot");
        bytes[family-1]+=n;++counts[family-1];
    }
    std::uint64_t events=0;unsigned family=0;
    for(auto t:{r.pool,r.contiguous}){
        if(t.live_count!=counts[family]||t.live_requested!=bytes[family]||t.peak_requested<t.live_requested||
            t.allocations<t.releases||t.allocations-t.releases!=t.live_count||
            (!t.allocations&&t.peak_requested))return fail("Inconsistent ledger totals");
        events+=std::uint64_t(t.allocations)+t.releases+t.failures;++family;
    }
    if(events!=r.sequence)return fail("Ledger sequence differs from totals");
    r.usable=true;r.reason="Scoped outstanding requested bytes; not physical pages or arena occupancy";return r;
}
bool ledger_progress(const LedgerSnapshot& p,const LedgerSnapshot& n){
    if(!p.coherent||!p.usable||p.faults||!n.coherent||!n.usable||n.faults||n.sequence<p.sequence)return false;
    auto monotonic=[](const LifetimeTotals& a,const LifetimeTotals& b){
        return b.allocations>=a.allocations&&b.releases>=a.releases&&b.failures>=a.failures&&b.peak_requested>=a.peak_requested;
    };
    if(!monotonic(p.pool,n.pool)||!monotonic(p.contiguous,n.contiguous))return false;
    auto equal=[](const LifetimeTotals& a,const LifetimeTotals& b){
        return a.live_count==b.live_count&&a.live_requested==b.live_requested&&a.peak_requested==b.peak_requested&&
            a.allocations==b.allocations&&a.releases==b.releases&&a.failures==b.failures;
    };
    return n.sequence!=p.sequence||(equal(p.pool,n.pool)&&equal(p.contiguous,n.contiguous));
}
std::string ledger_json(const LedgerSnapshot& r){
    std::ostringstream o;o<<"{\"schema\":\"xbetune-native-ledger-v1\",\"coherent\":"<<(r.coherent?"true":"false")
        <<",\"usable\":"<<(r.usable?"true":"false")<<",\"faults\":"<<r.faults<<",\"sequence\":"<<r.sequence
        <<",\"reason\":"<<json_string(r.reason)<<",\"physical_memory_measured\":false,\"patch_authorized\":false";
    auto totals=[&](const LifetimeTotals& t){o<<"{\"live_requested_bytes\":"<<t.live_requested<<",\"peak_requested_bytes\":"<<t.peak_requested
        <<",\"live_count\":"<<t.live_count<<",\"allocations\":"<<t.allocations<<",\"releases\":"<<t.releases<<",\"failures\":"<<t.failures<<'}';};
    if(r.usable){o<<",\"pool\":";totals(r.pool);o<<",\"contiguous\":";totals(r.contiguous);}
    o<<'}';return o.str();
}
}
