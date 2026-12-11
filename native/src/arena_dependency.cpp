#include "xbt/arena_dependency.hpp"
#include <algorithm>
#include <set>
#include <sstream>
namespace xbt {
namespace {
constexpr std::size_t group_limit=128,reference_limit=4096;
void require(bool b,const char* why){if(!b)throw Error(why);}
void word(Bytes& b,std::uint32_t n){for(unsigned i=0;i<4;++i)b.push_back(static_cast<std::uint8_t>(n>>(8*i)));}
bool exact(View b,std::initializer_list<std::uint8_t> v){return b.size()==v.size()&&std::equal(b.begin(),b.end(),v.begin());}
std::optional<View> ins_bytes(const Xbe& x,const Analysis& a,std::uint32_t va,std::uint32_t n){
    auto i=a.instruction(va);if(!i||i->size!=n||!a.covers(va,n))return {};
    auto s=x.section(va);if(!s||!s->preloaded()||!s->executable())return {};
    return x.read(va,n);
}
bool clear(const Xbe& x,const Analysis& a,std::uint32_t start,std::uint32_t len){
    if(start==x.entry()||!a.covers(start,len)||!x.read(start,len))return false;
    for(std::uint32_t j=0;j<len;++j)if(!a.incoming(start+j).empty())return false;
    return true;
}
bool store(const Xbe& x,const Analysis& a,std::uint32_t va,std::uint32_t slot){
    auto b=ins_bytes(x,a,va,5);return b&&(*b)[0]==0xa3&&u32(*b,1)==slot;
}
}
ArenaDependencies discover_arena_dependencies(const Xbe& x,const Analysis& a,std::stop_token stop){
    require(a.source==x.hash(),"Arena dependency source differs");
    ArenaDependencies out;out.source=x.hash();
    auto arenas=discover_arenas(x,a,stop);auto heaps=discover_heaps(x,a,stop);
    out.incomplete=arenas.incomplete||heaps.analysis_incomplete;out.cancelled=arenas.cancelled||heaps.cancelled;
    out.truncated=arenas.truncated||heaps.truncated;
    if(out.cancelled)return out;
    for(auto& root:heaps.allocations){
        if(stop.stop_requested()){out.cancelled=true;break;}
        if(!root.reviewable_direct_push||!root.nominal_bytes)continue;
        auto anchor=std::find_if(arenas.anchors.begin(),arenas.anchors.end(),[&](auto& v){
            return !v.ambiguous&&v.allocation_calls.size()==1&&v.allocation_calls[0]==root.call_va;
        });
        if(anchor==arenas.anchors.end())continue;
        // Exact local relationship: CALL pool; MOV [base],EAX;
        // TEST EAX,EAX; JZ failure; MOV [cursor],EAX;
        // MOV ECX,capacity; ADD EAX,ECX; MOV [limit],EAX.
        if(root.call_va>0xffffffa0u)continue;
        auto rs=root.call_va+6,ts=rs+5,jz=ts+2;
        auto test=ins_bytes(x,a,ts,2);auto branch=a.instruction(jz);
        if(!store(x,a,rs,anchor->pointer_slot)||!test||!exact(*test,{0x85,0xc0})||
            !branch||branch->flow!=Flow::conditional||!branch->target)continue;
        auto jb=x.read(jz,branch->size);
        if(!jb||!((branch->size==2&&(*jb)[0]==0x74)||(branch->size==6&&(*jb)[0]==0x0f&&(*jb)[1]==0x84)))continue;
        auto ci=jz+branch->size,sz=ci+5,add=sz+5,ls=add+2,end=ls+5;
        auto cb=ins_bytes(x,a,ci,5),sb=ins_bytes(x,a,sz,5),ab=ins_bytes(x,a,add,2),lb=ins_bytes(x,a,ls,5);
        if(!cb||!sb||!ab||!lb||(*cb)[0]!=0xa3||(*sb)[0]!=0xb9||u32(*sb,1)!=*root.nominal_bytes||
            !exact(*ab,{0x03,0xc1})||(*lb)[0]!=0xa3||*branch->target<end||!a.instruction(*branch->target)||
            !clear(x,a,root.writer_va,end-root.writer_va))continue;
        auto cursor=u32(*cb,1),limit=u32(*lb,1);
        if(cursor==limit||cursor==anchor->pointer_slot||limit==anchor->pointer_slot)continue;
        ArenaDependency g;g.root_call=root.call_va;g.size_writer=root.writer_va;g.pointer_slot=anchor->pointer_slot;
        g.cursor_slot=cursor;g.limit_slot=limit;g.capacity_bytes=*root.nominal_bytes;g.root_store=rs;g.null_branch=jz;
        g.cursor_init=ci;g.limit_size_writer=sz;g.limit_add=add;g.limit_store=ls;g.failure_target=*branch->target;
        std::set<std::uint32_t> known{rs,ci,ls};
        // Match exact free argument from the anchor; no assumption about
        // arbitrary later references to the base or limit.
        auto free=anchor->release_calls.front();if(free>=6)known.insert(free-6);
        bool conflicting=false;
        for(auto& c:arenas.cursors)if(c.cursor_slot==cursor){
            if(c.limit_slot!=limit){conflicting=true;continue;}
            g.cursor_stores.push_back(c.store_va);known.insert(c.load_va);known.insert(c.store_va);known.insert(c.compare_va);
        }
        if(g.cursor_stores.empty()||conflicting)continue;
        if(out.groups.size()>=group_limit){out.truncated=true;break;}
        std::set<std::uint32_t> unknown;
        for(auto slot:{g.pointer_slot,cursor,limit})for(auto r:a.incoming(slot)){
            if(r.kind!=RefKind::absolute_memory||!known.contains(r.from)){
                if(unknown.size()>=reference_limit){out.truncated=true;break;}
                unknown.insert(r.from);
            }
        }
        g.unclassified_references.assign(unknown.begin(),unknown.end());
        // Equal constants are research blockers, not automatically related.
        for(auto& i:a.instructions){
            if(stop.stop_requested()){out.cancelled=true;break;}
            if(i.va==g.size_writer||i.va==sz||i.imm_size!=4||std::size_t(i.imm_offset)+4>i.size)continue;
            auto b=x.read(i.va,i.size);
            if(b&&u32(*b,i.imm_offset)==g.capacity_bytes){
                if(g.other_capacity_immediates.size()>=reference_limit){out.truncated=true;break;}
                g.other_capacity_immediates.push_back(i.va);
            }
        }
        g.structurally_linked=true;out.groups.push_back(std::move(g));
        if(out.cancelled||out.truncated)break;
    }
    out.incomplete=out.incomplete||out.cancelled||out.truncated;return out;
}
std::string arena_dependencies_json(const ArenaDependencies& r){
    std::ostringstream o;o<<"{\"schema\":\"xbetune-native-arena-dependencies-v1\",\"source_sha256\":\""<<hex(r.source)
        <<"\",\"incomplete\":"<<(r.incomplete?"true":"false")<<",\"cancelled\":"<<(r.cancelled?"true":"false")
        <<",\"truncated\":"<<(r.truncated?"true":"false")<<",\"semantic_closure_verified\":false,\"patch_authorized\":false,\"groups\":[";
    auto values=[&](const auto& v){o<<'[';bool c=false;for(auto n:v){if(c)o<<',';c=true;o<<n;}o<<']';};
    bool comma=false;for(auto& g:r.groups){
        if(comma)o<<',';comma=true;
        o<<"{\"root_call\":"<<g.root_call<<",\"size_writer\":"<<g.size_writer<<",\"pointer_slot\":"<<g.pointer_slot
         <<",\"cursor_slot\":"<<g.cursor_slot<<",\"limit_slot\":"<<g.limit_slot<<",\"capacity_bytes\":"<<g.capacity_bytes
         <<",\"cursor_init\":"<<g.cursor_init<<",\"limit_size_writer\":"<<g.limit_size_writer<<",\"limit_store\":"<<g.limit_store
         <<",\"failure_target\":"<<g.failure_target<<",\"cursor_stores\":";values(g.cursor_stores);
        o<<",\"unclassified_references\":";values(g.unclassified_references);
        o<<",\"other_capacity_immediates\":";values(g.other_capacity_immediates);o<<'}';
    }o<<"]}";return o.str();
}
ArenaCapacityExperiment generate_arena_capacity_experiment(const Xbe& x,const MemorySession& session,const ArenaDependencyReview& review,
        const Limits& limits,std::stop_token stop){
    auto& e=session.evidence();auto& v=review.arena;auto cut=session.next_cut();
    require(cut&&v.scope==e.scope&&x.hash()==e.scope.source&&e.original_bytes==v.capacity_bytes&&v.pointer_semantics_reviewed&&
        review.consumers_reviewed&&review.writer_closure_reviewed&&review.failure_path_reviewed,"Explicit reviewed arena trial required");
    auto a=analyze(x,limits,stop);auto d=discover_arena_dependencies(x,a,stop);
    require(!d.incomplete&&!d.cancelled&&!d.truncated,"Incomplete arena dependencies");
    const ArenaDependency* found=nullptr;
    for(auto& g:d.groups)if(g.root_call==v.root_call&&g.pointer_slot==v.pointer_slot&&g.cursor_slot==v.cursor_slot&&
        g.limit_slot==v.limit_slot&&g.capacity_bytes==v.capacity_bytes&&g.size_writer==e.writer_va){
        require(!found,"Ambiguous arena group");found=&g;
    }
    require(found&&found->unclassified_references.empty()&&found->other_capacity_immediates.empty(),"Unclassified arena dependency");
    auto next=e.original_bytes-*cut;
    std::vector<Recipe> rows;
    auto add=[&](const char* id,std::uint32_t va,std::uint8_t op,const char* dependency){
        auto b=x.read(va,5);require(b&&(*b)[0]==op&&u32(*b,1)==e.original_bytes,"Arena scalar differs");
        Bytes replacement{op};word(replacement,next);
        rows.push_back({id,va,Bytes(b->begin(),b->end()),std::move(replacement),"arena-capacity",{dependency},{}});
    };
    add("arena-root-size",found->size_writer,0x68,"arena-limit-size");
    add("arena-limit-size",found->limit_size_writer,0xb9,"arena-root-size");
    auto tx=apply_immediate_experiment(x,x.hash(),rows,limits,stop);Xbe y(tx.image);
    auto updated=discover_arena_dependencies(y,analyze(y,limits,stop),stop);
    require(!updated.incomplete&&std::any_of(updated.groups.begin(),updated.groups.end(),[&](auto& g){
        return g.root_call==found->root_call&&g.size_writer==found->size_writer&&g.limit_size_writer==found->limit_size_writer&&
            g.capacity_bytes==next&&g.pointer_slot==found->pointer_slot&&g.cursor_slot==found->cursor_slot&&g.limit_slot==found->limit_slot&&
            g.cursor_stores==found->cursor_stores&&g.unclassified_references.empty()&&g.other_capacity_immediates.empty();
    }),"Arena candidate dependency reconstruction differs");
    require(restore(tx.image,tx)==Bytes(x.bytes().begin(),x.bytes().end())&&!stop.stop_requested(),"Arena trial rollback differs");
    Bytes identity{'X','B','T','A','C','A','P',1};
    for(auto& h:{x.hash(),e.scope.hardware_profile,e.scope.configuration,tx.candidate,sha256(encode_journal(tx))})
        identity.insert(identity.end(),h.begin(),h.end());
    word(identity,static_cast<std::uint32_t>(e.scope.relative_xbe.size()));identity.insert(identity.end(),e.scope.relative_xbe.begin(),e.scope.relative_xbe.end());
    for(auto n:{v.root_call,v.pointer_slot,v.cursor_slot,v.limit_slot,found->size_writer,found->limit_size_writer,e.original_bytes,*cut})word(identity,n);
    return {std::move(tx),sha256(identity),*cut,next};
}
}
