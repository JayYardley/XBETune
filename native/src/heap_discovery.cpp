#include "xbt/heap_discovery.hpp"
#include <algorithm>
#include <map>
#include <set>
#include <sstream>
#include <tuple>
namespace xbt {
namespace {
constexpr std::size_t site_limit=4096,global_limit=256,writer_limit=64,ref_limit=4096;
std::optional<AllocationKind> kind(std::uint32_t n){
    switch(n){
        case 14:return AllocationKind::pool;
        case 15:return AllocationKind::tagged_pool;
        case 165:return AllocationKind::contiguous;
        case 166:return AllocationKind::contiguous_ex;
        case 17:return AllocationKind::pool_release;
        case 171:return AllocationKind::contiguous_release;
        default:return {};
    }
}
bool release(AllocationKind k){return k==AllocationKind::pool_release||k==AllocationKind::contiguous_release;}
const char* name(AllocationKind k){
    switch(k){case AllocationKind::pool:return "pool";case AllocationKind::tagged_pool:return "tagged_pool";
    case AllocationKind::contiguous:return "contiguous";case AllocationKind::contiguous_ex:return "contiguous_ex";
    case AllocationKind::pool_release:return "pool_release";case AllocationKind::contiguous_release:return "contiguous_release";}
    return "unknown";
}
const char* name(SizeKind k){
    switch(k){case SizeKind::immediate_push:return "immediate_push";case SizeKind::register_immediate:return "register_immediate";
    case SizeKind::global_load:return "global_load";default:return "unknown";}
}
const char* flag(bool b){return b?"true":"false";}
bool code(const Xbe& x,std::uint32_t va,std::size_t n){
    auto s=x.section(va);return s&&s->executable()&&s->preloaded()&&x.read(va,n).has_value();
}
bool scalar(std::uint32_t n){return n>0&&n<=128u*1024u*1024u;}
bool not_pointer(const Xbe& x,std::uint32_t n){return n<x.base()||std::uint64_t(n)-x.base()>=x.image_size();}
bool clear(const Xbe& x,const Analysis& a,std::uint32_t va,std::size_t len){
    if(!within(va,len,0x100000000ull)||!code(x,va,len)||!a.covers(va,len)||va==x.entry())return false;
    for(std::size_t j=0;j<len;++j)
        if(!a.incoming(va+static_cast<std::uint32_t>(j)).empty())return false;
    return true;
}
const Instruction* previous(const Analysis& a,std::size_t i){
    if(!i||i>=a.instructions.size())return nullptr;
    auto& p=a.instructions[i-1];return std::uint64_t(p.va)+p.size==a.instructions[i].va&&p.flow==Flow::normal?&p:nullptr;
}
bool data_global(const Xbe& x,std::uint32_t va){
    auto s=x.section(va);
    return va%4==0&&s&&!s->executable()&&s->preloaded()&&(s->flags&1)!=0&&x.read(va,4).has_value();
}
}
HeapDiscovery discover_heaps(const Xbe& x,const Analysis& a,std::stop_token stop){
    if(a.source!=x.hash())throw Error("Heap analysis source differs");
    HeapDiscovery out;out.source=x.hash();out.analysis_incomplete=a.cancelled||a.budget_exhausted||a.ambiguous||!x.imports_resolved();
    if(stop.stop_requested()||a.cancelled){out.cancelled=true;return out;}
    std::map<std::uint32_t,std::uint32_t> imports;
    for(auto i:x.imports())if(kind(i.ordinal))imports.emplace(i.slot,i.ordinal);
    std::set<std::uint32_t> globals;
    for(std::size_t i=0;i<a.instructions.size();++i){
        if(stop.stop_requested()){out.cancelled=true;break;}
        auto& ins=a.instructions[i];if(ins.flow!=Flow::call)continue;
        auto b=x.read(ins.va,ins.size);if(!b)continue;
        std::uint32_t slot=0,thunk=0;
        if(ins.size==6&&(*b)[0]==0xff&&(*b)[1]==0x15)slot=u32(*b,2);
        else if(ins.size==5&&(*b)[0]==0xe8&&ins.target){
            auto t=x.read(*ins.target,6);auto ti=a.instruction(*ins.target);
            if(!t||!ti||ti->size!=6||ti->flow!=Flow::jump||(*t)[0]!=0xff||(*t)[1]!=0x25||!code(x,*ins.target,6))continue;
            slot=u32(*t,2);thunk=*ins.target;
        }else continue;
        auto imp=imports.find(slot);if(imp==imports.end())continue;
        HeapLead lead;lead.call_va=ins.va;lead.slot=slot;lead.ordinal=imp->second;lead.thunk_va=thunk;lead.kind=*kind(lead.ordinal);
        lead.preloaded=code(x,ins.va,ins.size)&&x.section(slot)&&x.section(slot)->preloaded()&&x.read(slot,4).has_value();
        if(release(lead.kind)){
            ++out.release_count;if(out.releases.size()<site_limit)out.releases.push_back(lead);else out.truncated=true;
            continue;
        }
        ++out.allocation_count;
        auto p=previous(a,i);
        if(p){
            auto pb=x.read(p->va,p->size);auto span=static_cast<std::size_t>(p->size)+ins.size;
            if(pb&&lead.preloaded&&x.section(p->va)==x.section(ins.va)&&clear(x,a,p->va,span)){
                lead.argument_va=p->va;lead.local_flow_clear=true;
                if(p->size==5&&(*pb)[0]==0x68&&p->imm_offset==1&&p->imm_size==4){
                    auto n=u32(*pb,1);
                    if(scalar(n)&&not_pointer(x,n)){
                        lead.size_kind=SizeKind::immediate_push;lead.writer_va=p->va;lead.nominal_bytes=n;
                        lead.reviewable_direct_push=!thunk&&(lead.ordinal==14||lead.ordinal==15)&&n>=256u*1024u&&n%4096==0;
                    }
                }else if(p->size==1&&(*pb)[0]>=0x50&&(*pb)[0]<=0x57&&(*pb)[0]!=0x54&&(*pb)[0]!=0x55){
                    auto q=previous(a,i-1);
                    if(q&&q->size==5&&x.section(q->va)==x.section(ins.va)&&clear(x,a,q->va,span+5)){
                        auto qb=x.read(q->va,5);
                        if(qb&&(*qb)[0]==static_cast<std::uint8_t>(0xb8+((*pb)[0]-0x50))&&q->imm_offset==1&&q->imm_size==4){
                            auto n=u32(*qb,1);
                            if(scalar(n)&&not_pointer(x,n)){lead.size_kind=SizeKind::register_immediate;lead.writer_va=q->va;lead.nominal_bytes=n;}
                        }
                    }
                }else if(p->size==6&&(*pb)[0]==0xff&&(*pb)[1]==0x35){
                    auto va=u32(*pb,2);
                    if(data_global(x,va)){
                        lead.size_kind=SizeKind::global_load;lead.global_va=va;
                        if(globals.size()<global_limit||globals.contains(va))globals.insert(va);else out.truncated=true;
                    }
                }
            }
        }
        if(lead.size_kind==SizeKind::unknown)++out.unknown_size_count;
        if(out.allocations.size()<site_limit)out.allocations.push_back(lead);else out.truncated=true;
    }
    for(auto va:globals){
        if(stop.stop_requested()){out.cancelled=true;break;}
        GlobalCapacityLead g;g.va=va;auto bytes=x.read(va,4);
        if(bytes){auto n=u32(*bytes,0);if(scalar(n)&&not_pointer(x,n))g.initial_bytes=n;}
        auto refs=a.incoming(va);g.decoded_references=refs.size();
        std::size_t count=0;
        for(auto ref:refs){
            if(stop.stop_requested()){out.cancelled=true;break;}
            if(++count>ref_limit){g.reference_budget_exhausted=true;out.truncated=true;break;}
            auto ins=a.instruction(ref.from);auto b=x.read(ref.from,10);
            if(ref.kind==RefKind::absolute_memory&&ins&&ins->size==10&&ins->flow==Flow::normal&&
                ins->imm_offset==6&&ins->imm_size==4&&b&&(*b)[0]==0xc7&&(*b)[1]==0x05&&u32(*b,2)==va&&code(x,ref.from,10)){
                auto n=u32(*b,6);
                if(g.constant_writers.size()<writer_limit)g.constant_writers.push_back(ref.from);
                else{g.reference_budget_exhausted=true;out.truncated=true;}
                if(!scalar(n)||!not_pointer(x,n))g.conflicting_constants=true;
                else if(g.constant_bytes&&*g.constant_bytes!=n)g.conflicting_constants=true;
                else g.constant_bytes=n;
            }else ++g.other_references;
        }
        if(g.conflicting_constants||g.reference_budget_exhausted)g.constant_bytes.reset();
        out.globals.push_back(std::move(g));
    }
    // Priority is research order only. Never sum nominal requests as RAM.
    std::sort(out.allocations.begin(),out.allocations.end(),[](const auto& l,const auto& r){
        auto score=[](const auto& v){return v.reviewable_direct_push?0:v.size_kind==SizeKind::global_load?1:v.nominal_bytes?2:3;};
        if(score(l)!=score(r))return score(l)<score(r);
        if(l.nominal_bytes!=r.nominal_bytes)return l.nominal_bytes>r.nominal_bytes;
        return l.call_va<r.call_va;
    });
    out.analysis_incomplete=out.analysis_incomplete||out.cancelled||out.truncated||
        std::any_of(a.issues.begin(),a.issues.end(),[&](auto issue){
            if(issue.kind!=IssueKind::unresolved_transfer)return true;
            auto b=x.read(issue.va,6);if(!b||(*b)[0]!=0xff||((*b)[1]!=0x15&&(*b)[1]!=0x25))return true;
            auto slot=u32(*b,2);return std::none_of(x.imports().begin(),x.imports().end(),[&](auto imp){return imp.slot==slot;});
        });
    return out;
}
std::string heap_discovery_json(const HeapDiscovery& r){
    std::ostringstream o;
    o<<"{\"schema\":\"xbetune-native-heap-discovery-v1\",\"source_sha256\":\""<<hex(r.source)
     <<"\",\"allocation_count\":"<<r.allocation_count<<",\"release_count\":"<<r.release_count
     <<",\"unknown_size_count\":"<<r.unknown_size_count<<",\"cancelled\":"<<flag(r.cancelled)
     <<",\"truncated\":"<<flag(r.truncated)<<",\"analysis_incomplete\":"<<flag(r.analysis_incomplete)
     <<",\"ownership_verified\":false,\"physical_memory_measured\":false,\"patch_authorized\":false";
    auto opt=[&](std::optional<std::uint32_t> n){if(n)o<<*n;else o<<"null";};
    auto rows=[&](const char* key,const std::vector<HeapLead>& v){
        o<<",\""<<key<<"\":[";bool first=true;
        for(auto& l:v){
            if(!first)o<<',';first=false;
            o<<"{\"call_va\":"<<l.call_va<<",\"slot\":"<<l.slot<<",\"ordinal\":"<<l.ordinal<<",\"thunk_va\":"<<l.thunk_va
             <<",\"kind\":\""<<name(l.kind)<<"\",\"size_kind\":\""<<name(l.size_kind)<<"\",\"argument_va\":"<<l.argument_va
             <<",\"writer_va\":"<<l.writer_va<<",\"global_va\":"<<l.global_va<<",\"nominal_bytes\":";
            opt(l.nominal_bytes);o<<",\"preloaded\":"<<flag(l.preloaded)<<",\"local_flow_clear\":"<<flag(l.local_flow_clear)
              <<",\"reviewable_direct_push\":"<<flag(l.reviewable_direct_push)<<'}';
        }o<<']';
    };
    rows("allocations",r.allocations);rows("releases",r.releases);o<<",\"globals\":[";bool first=true;
    for(auto& g:r.globals){
        if(!first)o<<',';first=false;o<<"{\"va\":"<<g.va<<",\"initial_bytes\":";opt(g.initial_bytes);
        o<<",\"constant_bytes\":";opt(g.constant_bytes);o<<",\"decoded_references\":"<<g.decoded_references
         <<",\"other_references\":"<<g.other_references<<",\"conflicting_constants\":"<<flag(g.conflicting_constants)
         <<",\"reference_budget_exhausted\":"<<flag(g.reference_budget_exhausted)<<",\"constant_writers\":[";
        bool comma=false;for(auto w:g.constant_writers){if(comma)o<<',';comma=true;o<<w;}o<<"]}";
    }o<<"]}";return o.str();
}
}
