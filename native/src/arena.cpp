#include "xbt/arena.hpp"
#include <algorithm>
#include <map>
#include <set>
#include <sstream>
namespace xbt {
namespace {
constexpr std::size_t max_leads=1024,max_samples=65536;
bool nonzero(const Sha256& h){return std::any_of(h.begin(),h.end(),[](auto n){return n!=0;});}
bool phase_ok(MemoryPhase p){return p==MemoryPhase::menu||p==MemoryPhase::gameplay||p==MemoryPhase::transition||p==MemoryPhase::movie;}
bool writable(const Xbe& x,std::uint32_t va){
    auto s=x.section(va);
    return va%4==0&&s&&!s->executable()&&s->preloaded()&&(s->flags&1)&&x.read(va,4)&&
        std::none_of(x.imports().begin(),x.imports().end(),[&](auto k){return k.slot==va;});
}
bool window(const Xbe& x,const Analysis& a,std::size_t from,std::size_t count){
    if(from>=a.instructions.size()||count>a.instructions.size()-from)return false;
    auto& first=a.instructions[from];auto s=x.section(first.va);
    if(!s||!s->executable()||!s->preloaded()||first.va==x.entry())return false;
    std::uint64_t end=first.va;
    for(std::size_t i=from;i<from+count;++i){
        auto& ins=a.instructions[i];
        if(ins.va!=end||x.section(ins.va)!=s||!x.read(ins.va,ins.size))return false;
        for(std::uint32_t j=0;j<ins.size;++j)if(!a.incoming(ins.va+j).empty())return false;
        end+=ins.size;
    }
    return a.covers(first.va,static_cast<std::size_t>(end-first.va));
}
std::optional<std::uint32_t> absolute(const Xbe& x,const Instruction& i,std::uint8_t op){
    auto b=x.read(i.va,i.size);
    if(i.flow==Flow::normal&&i.size==5&&b&&(*b)[0]==op){
        auto va=u32(*b,1);if(writable(x,va))return va;
    }
    return {};
}
bool contiguous_family(std::uint32_t ordinal){return ordinal==165||ordinal==166||ordinal==171;}
}
ArenaDiscovery discover_arenas(const Xbe& x,const Analysis& a,std::stop_token stop){
    if(a.source!=x.hash())throw Error("Arena source identity differs");
    ArenaDiscovery r;r.source=x.hash();
    auto d=discover_heaps(x,a,stop);
    r.incomplete=d.analysis_incomplete;r.cancelled=d.cancelled;r.truncated=d.truncated;
    if(r.cancelled||stop.stop_requested()){r.cancelled=true;return r;}
    struct Entry {ArenaAnchor anchor;std::set<bool> alloc_family,free_family;std::set<std::uint32_t> known;};
    std::map<std::uint32_t,Entry> by_slot;
    auto index=[&](std::uint32_t va){return static_cast<std::size_t>(std::lower_bound(a.instructions.begin(),a.instructions.end(),va,
        [](const auto& i,auto v){return i.va<v;})-a.instructions.begin());};
    for(auto* list:{&d.allocations,&d.releases}){
        bool release=list==&d.releases;
        for(auto& l:*list){
            if(stop.stop_requested()){r.cancelled=true;return r;}
            auto i=index(l.call_va);if(i>=a.instructions.size())continue;
            std::optional<std::uint32_t> slot;std::uint32_t access=0;
            if(!release&&window(x,a,i,2)){
                slot=absolute(x,a.instructions[i+1],0xa3);access=a.instructions[i+1].va;
            }else if(release&&i&&window(x,a,i-1,2)){
                auto& ins=a.instructions[i-1];auto b=x.read(ins.va,ins.size);
                if(ins.flow==Flow::normal&&ins.size==6&&b&&(*b)[0]==0xff&&(*b)[1]==0x35&&writable(x,u32(*b,2))){
                    slot=u32(*b,2);access=ins.va;
                }
            }
            if(!slot)continue;
            if(!by_slot.contains(*slot)&&by_slot.size()>=max_leads){r.truncated=true;continue;}
            auto& e=by_slot[*slot];e.anchor.pointer_slot=*slot;e.known.insert(access);
            if(release){e.anchor.release_calls.push_back(l.call_va);e.free_family.insert(contiguous_family(l.ordinal));}
            else{e.anchor.allocation_calls.push_back(l.call_va);e.alloc_family.insert(contiguous_family(l.ordinal));}
        }
    }
    for(auto& [va,e]:by_slot){
        if(stop.stop_requested()){r.cancelled=true;return r;}
        if(e.anchor.allocation_calls.empty())continue;
        for(auto ref:a.incoming(va))if(!e.known.contains(ref.from))++e.anchor.other_references;
        e.anchor.matching_family=e.alloc_family.size()==1&&e.alloc_family==e.free_family;
        e.anchor.ambiguous=e.anchor.allocation_calls.size()!=1||e.anchor.release_calls.size()!=1||!e.anchor.matching_family;
        r.anchors.push_back(std::move(e.anchor));
    }
    // Exact straight-line MOV EAX,[cursor]; ADD EAX,r32;
    // CMP EAX,[limit]; JA failure; MOV [cursor],EAX.
    // A branch target at or within the success path blocks attribution.
    for(std::size_t i=0;i+4<a.instructions.size();++i){
        if(stop.stop_requested()){r.cancelled=true;break;}
        auto& load=a.instructions[i];auto cursor=absolute(x,load,0xa1);
        if(!cursor||!window(x,a,i,5))continue;
        auto& add=a.instructions[i+1];auto& cmp=a.instructions[i+2];auto& branch=a.instructions[i+3];auto& store=a.instructions[i+4];
        auto ab=x.read(add.va,add.size),cb=x.read(cmp.va,cmp.size),bb=x.read(branch.va,branch.size);
        if(!ab||!cb||!bb||add.flow!=Flow::normal||cmp.flow!=Flow::normal||add.size!=2||
            (*ab)[0]!=0x03||((*ab)[1]&0xf8)!=0xc0||((*ab)[1]&7)==0||((*ab)[1]&7)==4||
            cmp.size!=6||(*cb)[0]!=0x3b||(*cb)[1]!=0x05||!writable(x,u32(*cb,2))||
            branch.flow!=Flow::conditional||!branch.target||
            !((branch.size==2&&(*bb)[0]==0x77)||(branch.size==6&&(*bb)[0]==0x0f&&(*bb)[1]==0x87))||
            *branch.target<std::uint64_t(store.va)+store.size||!a.instruction(*branch.target)||
            absolute(x,store,0xa3)!=cursor||u32(*cb,2)==*cursor)continue;
        if(r.cursors.size()>=max_leads){r.truncated=true;break;}
        r.cursors.push_back({*cursor,u32(*cb,2),load.va,add.va,cmp.va,branch.va,store.va});
    }
    r.incomplete=r.incomplete||r.truncated||r.cancelled;return r;
}
std::string arena_discovery_json(const ArenaDiscovery& r){
    std::ostringstream o;o<<"{\"schema\":\"xbetune-native-arena-discovery-v1\",\"source_sha256\":\""<<hex(r.source)
        <<"\",\"incomplete\":"<<(r.incomplete?"true":"false")<<",\"cancelled\":"<<(r.cancelled?"true":"false")
        <<",\"truncated\":"<<(r.truncated?"true":"false")<<",\"ownership_verified\":false,\"patch_authorized\":false,\"anchors\":[";
    auto addresses=[&](const std::vector<std::uint32_t>& v){bool c=false;o<<'[';for(auto n:v){if(c)o<<',';c=true;o<<n;}o<<']';};
    bool comma=false;
    for(auto& a:r.anchors){
        if(comma)o<<',';comma=true;o<<"{\"pointer_slot\":"<<a.pointer_slot<<",\"allocation_calls\":";addresses(a.allocation_calls);
        o<<",\"release_calls\":";addresses(a.release_calls);o<<",\"other_references\":"<<a.other_references
         <<",\"matching_family\":"<<(a.matching_family?"true":"false")<<",\"ambiguous\":"<<(a.ambiguous?"true":"false")<<'}';
    }
    o<<"],\"cursor_leads\":[";comma=false;
    for(auto& c:r.cursors){if(comma)o<<',';comma=true;o<<"{\"cursor_slot\":"<<c.cursor_slot<<",\"limit_slot\":"<<c.limit_slot
        <<",\"load_va\":"<<c.load_va<<",\"add_va\":"<<c.add_va<<",\"compare_va\":"<<c.compare_va
        <<",\"branch_va\":"<<c.branch_va<<",\"store_va\":"<<c.store_va<<'}';}
    o<<"]}";return o.str();
}
ArenaOccupancy summarize_arena_samples(const Xbe& x,const ArenaReview& review,std::span<const ArenaObservation> samples,
    std::span<const MemoryPhase> required,const Limits& limits,std::stop_token stop){
    ArenaOccupancy out;
    auto fail=[](const char* msg){ArenaOccupancy r;r.reason=msg;return r;};
    if(review.scope.source!=x.hash()||!nonzero(review.scope.hardware_profile)||!nonzero(review.scope.configuration)||
        review.scope.relative_xbe.empty()||review.scope.relative_xbe.size()>1024||!review.scope.relative_xbe.ends_with(".xbe")||
        !review.pointer_semantics_reviewed||!review.capacity_bytes||review.capacity_bytes%4096||
        review.pointer_slot==review.cursor_slot||review.pointer_slot==review.limit_slot||
        samples.empty()||samples.size()>max_samples||required.empty()||required.size()>4)return fail("Invalid reviewed arena identity");
    auto a=analyze(x,limits,stop);auto d=discover_arenas(x,a,stop);auto heaps=discover_heaps(x,a,stop);
    if(d.incomplete||d.cancelled||d.truncated||stop.stop_requested())return fail("Incomplete arena research");
    auto root=std::find_if(heaps.allocations.begin(),heaps.allocations.end(),[&](auto& l){return l.call_va==review.root_call&&l.nominal_bytes==review.capacity_bytes;});
    if(root==heaps.allocations.end())return fail("Reviewed capacity does not match root allocation");
    auto anchor=std::find_if(d.anchors.begin(),d.anchors.end(),[&](auto& l){return l.pointer_slot==review.pointer_slot&&!l.ambiguous&&l.allocation_calls.front()==review.root_call;});
    if(anchor==d.anchors.end()||std::none_of(d.cursors.begin(),d.cursors.end(),[&](auto& c){return c.cursor_slot==review.cursor_slot&&c.limit_slot==review.limit_slot;}))
        return fail("Reviewed root or cursor pattern not discovered");
    std::set<MemoryPhase> phases;
    for(auto p:required)if(!phase_ok(p)||!phases.insert(p).second)return fail("Invalid required phases");
    if(!phases.contains(MemoryPhase::menu)||!phases.contains(MemoryPhase::gameplay)||!phases.contains(MemoryPhase::transition))
        return fail("Required core phases missing");
    struct Run {MemoryPhase phase{};std::uint32_t sequence{},base{},count{};};
    std::map<Sha256,Run> runs;std::map<MemoryPhase,ArenaPhaseSummary> summary;
    out.capacity_bytes=review.capacity_bytes;
    for(auto& s:samples){
        if(stop.stop_requested())return fail("Arena sampling cancelled");
        if(s.candidate!=x.hash()||!nonzero(s.run_id)||!phases.contains(s.phase)||!s.stable||!s.sequence||
            !s.base||s.base%4||s.cursor<s.base||s.limit<s.cursor||std::uint64_t(s.base)+review.capacity_bytes!=s.limit||
            s.limit>0x80000000u)return fail("Unmatched or inconsistent arena sample");
        auto [i,inserted]=runs.emplace(s.run_id,Run{s.phase,0,s.base,0});
        if(i->second.phase!=s.phase||i->second.base!=s.base||s.sequence<=i->second.sequence)return fail("Changed or reused run identity");
        i->second.sequence=s.sequence;++i->second.count;
        auto& p=summary[s.phase];p.phase=s.phase;++p.samples;if(inserted)++p.independent_runs;
        p.sampled_peak_bytes=std::max(p.sampled_peak_bytes,s.cursor-s.base);
        out.sampled_peak_bytes=std::max(out.sampled_peak_bytes,s.cursor-s.base);
    }
    for(auto& [id,run]:runs){(void)id;if(run.count<2)return fail("Need repeated observations within each run");}
    for(auto p:required){
        auto i=summary.find(p);if(i==summary.end()||i->second.independent_runs<2)return fail("Need two independent local runs per phase");
        out.phases.push_back(i->second);
    }
    out.usable=true;out.reason="Sampled cursor span is a lower bound on peak occupancy, not a safe resize limit";return out;
}
std::string arena_occupancy_json(const ArenaOccupancy& r){
    std::ostringstream o;o<<"{\"schema\":\"xbetune-native-arena-samples-v1\",\"usable\":"<<(r.usable?"true":"false")
        <<",\"reason\":"<<json_string(r.reason)<<",\"maximum_occupancy_verified\":false,\"physical_memory_measured\":false,\"patch_authorized\":false";
    if(r.usable){
        o<<",\"capacity_bytes\":"<<r.capacity_bytes<<",\"sampled_peak_lower_bound_bytes\":"<<r.sampled_peak_bytes<<",\"phases\":[";
        bool comma=false;for(auto& p:r.phases){if(comma)o<<',';comma=true;o<<"{\"phase\":"<<static_cast<unsigned>(p.phase)
            <<",\"sampled_peak_lower_bound_bytes\":"<<p.sampled_peak_bytes<<",\"samples\":"<<p.samples<<",\"independent_runs\":"<<p.independent_runs<<'}';}o<<']';
    }
    o<<'}';return o.str();
}
}
