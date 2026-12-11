#include "xbt/lifetime_recorder.hpp"
#include <algorithm>
#include <set>
namespace xbt {
namespace {
void require(bool b,const char* msg){if(!b)throw Error(msg);}
bool eq(View a,View b){return a.size()==b.size()&&std::equal(a.begin(),a.end(),b.begin());}
bool zero(View a){return std::all_of(a.begin(),a.end(),[](auto n){return n==0;});}
bool phase_ok(MemoryPhase p){return p==MemoryPhase::menu||p==MemoryPhase::gameplay||p==MemoryPhase::transition||p==MemoryPhase::movie;}
void word(Bytes& b,std::uint32_t n){for(unsigned i=0;i<4;++i)b.push_back(static_cast<std::uint8_t>(n>>(8*i)));}
void rel(Bytes& b,std::uint32_t va,std::uint32_t target){
    b.push_back(0xe8);auto next=std::uint64_t(va)+b.size()+4;
    auto d=std::int64_t(target)-static_cast<std::int64_t>(next);
    require(d>=INT32_MIN&&d<=INT32_MAX,"Recorder relative call exceeds range");
    word(b,static_cast<std::uint32_t>(d));
}
bool overlap(std::uint32_t a,std::uint32_t n,std::uint32_t b,std::uint32_t m){
    return a<std::uint64_t(b)+m&&b<std::uint64_t(a)+n;
}
}
RecorderSnapshot decode_lifetime_recorder(View first,View second){
    RecorderSnapshot r;
    auto fail=[&](const char* s){r.reason=s;r.calls.clear();return r;};
    if(first.size()!=lifetime_recorder_bytes||!eq(first,second))return fail("Recorder snapshots differ");
    if(u32(first,0))return fail("Recorder busy");
    r.coherent=true;r.faults=u32(first,4);
    if(r.faults)return fail("Recorder reports sticky fault");
    auto count=u32(first,8);
    if(count>lifetime_recorder_capacity||u32(first,12))return fail("Invalid recorder header");
    for(std::uint32_t i=0;i<count;++i){
        auto at=16u+i*16u;
        RecordedCall c{u32(first,at),u32(first,at+4),u32(first,at+8),u32(first,at+12)};
        if(c.sequence!=i+1||!c.call_va||c.requested_bytes>128u*1024u*1024u)return fail("Invalid recorder row");
        r.calls.push_back(c);
    }
    if(!zero(first.subspan(16u+count*16u)))return fail("Nonzero unwritten recorder tail");
    r.usable=true;r.reason="Stable local completed-call snapshot; no runtime identity or phase attestation";return r;
}
std::vector<LifetimeEvent> label_lifetime_calls(const RecorderSnapshot& r,std::span<const LifetimeBoundary> boundaries){
    require(r.coherent&&r.usable&&!r.faults&&!r.calls.empty()&&r.calls.size()<=lifetime_recorder_capacity&&
        !boundaries.empty()&&boundaries.size()<=64&&boundaries.front().first_call_index==0,"Missing stable trace or phase start");
    std::vector<LifetimeEvent> events;std::uint32_t seq=1;
    for(std::size_t i=0;i<boundaries.size();++i){
        auto from=boundaries[i].first_call_index;
        auto to=i+1<boundaries.size()?std::size_t(boundaries[i+1].first_call_index):r.calls.size();
        auto phase=boundaries[i].phase;
        require(phase_ok(phase)&&from<to&&to<=r.calls.size(),"Invalid or empty phase range");
        events.push_back({seq++,0,0,0,phase,true});
        for(auto j=std::size_t(from);j<to;++j){
            auto& c=r.calls[j];
            require(c.sequence==j+1&&c.call_va&&c.requested_bytes<=128u*1024u*1024u,"Invalid recorded call");
            events.push_back({seq++,c.call_va,c.pointer,c.requested_bytes,phase,false});
        }
    }return events;
}
namespace {
LifetimeWrapper build_one(const Xbe& x,const Analysis& a,const HeapDiscovery& d,std::uint32_t site,std::uint32_t wrapper,
        std::uint32_t state,std::uint32_t entry,std::stop_token stop,bool ledger=false,std::uint32_t mailbox=0){
    require(!d.cancelled&&!d.truncated&&!d.analysis_incomplete&&x.imports_resolved(),"Incomplete recorder discovery");
    std::optional<HeapLead> lead;
    for(auto* list:{&d.allocations,&d.releases})for(auto& l:*list)if(l.call_va==site){
        require(!lead,"Ambiguous recorder call");lead=l;
    }
    auto ins=a.instruction(site);auto original=x.read(site,6);
    require(lead&&lead->preloaded&&!lead->thunk_va&&ins&&ins->flow==Flow::call&&ins->size==6&&
        original&&(*original)[0]==0xff&&(*original)[1]==0x15&&u32(*original,2)==lead->slot&&
        a.covers(site,6)&&site!=x.entry(),"Unsupported exact recorder CALL");
    for(std::uint32_t i=0;i<6;++i)require(a.incoming(site+i).empty(),"Alternate recorder hook entry");
    // The caller must subsequently qualify actual RX/RW workspace mappings.
    // Reject obvious overlap, wraparound, or original-image placement here.
    auto end=std::uint64_t(x.base())+x.image_size();
    auto extent=[&](std::uint32_t va,std::uint32_t n){return va>=end&&std::uint64_t(va)+n<=0x80000000ull;};
    require(wrapper%16==0&&state%4==0&&extent(wrapper,128)&&extent(state,lifetime_recorder_bytes)&&extent(entry,1)&&
        !overlap(wrapper,128,state,lifetime_recorder_bytes)&&!overlap(entry,1,wrapper,128)&&!overlap(entry,1,state,lifetime_recorder_bytes),
        "Invalid recorder placement");
    if(mailbox)require(ledger&&mailbox%4==0&&extent(mailbox,4116)&&!overlap(mailbox,4116,state,lifetime_recorder_bytes)&&
        !overlap(mailbox,4116,wrapper,128)&&!overlap(mailbox,4116,entry,1),"Invalid ledger mailbox placement");
    unsigned argc=0;bool free=false;
    switch(lead->ordinal){
        case 14:case 165:argc=1;break;
        case 15:argc=2;break;
        case 166:argc=5;break;
        case 17:case 171:argc=1;free=true;break;
        default:throw Error("Unsupported recorder ABI");
    }
    LifetimeWrapper r{site,lead->slot,wrapper,state,entry,Bytes(original->begin(),original->end()),{},{}};
    auto& b=r.code;auto emit=[&](std::initializer_list<std::uint8_t> v){b.insert(b.end(),v);};
    // Copy the existing stdcall arguments in reverse. Kernel pops copies;
    // original args survive. Never change the request or returned value.
    for(unsigned i=0;i<argc;++i)emit({0xff,0x74,0x24,static_cast<std::uint8_t>(4*argc)});
    emit({0xff,0x15});word(b,lead->slot);
    // Preserve post-kernel integer state and flags. The recorder is built
    // integer-only, no x87/MMX/SSE, and uses four-byte stack alignment.
    emit({0x9c,0x60,0xfc});
    if(mailbox){emit({0x68});word(b,1029);emit({0x68});word(b,mailbox);}
    const auto extra=mailbox?8u:0u;
    if(free)emit({0x6a,0,0xff,0x74,0x24,static_cast<std::uint8_t>(44+extra)});
    else emit({0xff,0x74,0x24,static_cast<std::uint8_t>(40+extra),0xff,0x74,0x24,static_cast<std::uint8_t>(32+extra)});
    emit({0x68});word(b,ledger?lead->ordinal:site);emit({0x68});word(b,state);
    rel(b,wrapper,entry);emit({0x83,0xc4,static_cast<std::uint8_t>(mailbox?24:16),0x61,0x9d,0xc2,static_cast<std::uint8_t>(argc*4),0});
    require(b.size()<=128&&!stop.stop_requested(),"Recorder wrapper exceeds bound or cancelled");
    rel(r.redirect,site,wrapper);r.redirect.push_back(0x90);
    return r;
}
}
LifetimeWrapper build_lifetime_wrapper(const Xbe& x,std::uint32_t site,std::uint32_t wrapper,
        std::uint32_t state,std::uint32_t entry,bool reviewed,const Limits& limits,std::stop_token stop){
    require(reviewed&&!stop.stop_requested(),"Reviewed recorder ABI required");
    auto a=analyze(x,limits,stop);auto d=discover_heaps(x,a,stop);
    return build_one(x,a,d,site,wrapper,state,entry,stop);
}
std::vector<LifetimeWrapper> build_lifetime_wrappers(const Xbe& x,std::uint32_t wrapper,
        std::uint32_t state,std::uint32_t entry,bool reviewed,const Limits& limits,std::stop_token stop,bool ledger,std::uint32_t mailbox){
    require(reviewed&&!stop.stop_requested(),"Reviewed recorder ABI required");
    auto a=analyze(x,limits,stop);auto d=discover_heaps(x,a,stop);
    require(!d.cancelled&&!d.truncated&&!d.analysis_incomplete&&!d.allocations.empty()&&!d.releases.empty()&&
        d.allocations.size()+d.releases.size()<=24,"Unsupported recorder coverage or hook count");
    std::set<std::uint32_t> sites;bool pa=false,pf=false,ca=false,cf=false;
    for(auto& l:d.allocations){require(sites.insert(l.call_va).second,"Duplicate allocation site");if(l.ordinal==14||l.ordinal==15)pa=true;else ca=true;}
    for(auto& l:d.releases){require(sites.insert(l.call_va).second,"Duplicate release site");if(l.ordinal==17)pf=true;else cf=true;}
    require(pa==pf&&ca==cf,"Allocator family lacks matching discovered release or allocation");
    require(std::uint64_t(wrapper)+sites.size()*128<=0x80000000ull,"Wrapper placement overflow");
    std::vector<LifetimeWrapper> result;
    for(auto site:sites){result.push_back(build_one(x,a,d,site,wrapper,state,entry,stop,ledger,mailbox));wrapper+=128;}
    return result;
}
}
