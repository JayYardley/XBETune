#include "xbt/quad_experiment.hpp"
#include "xbt/patch.hpp"
#include "patch_internal.hpp"
#include <algorithm>
#include <bit>
#include <set>
#include <string_view>
namespace xbt {
namespace {
void require(bool b,const char* why){if(!b)throw Error(why);}
void word(Bytes& b,std::uint32_t v){for(unsigned i=0;i<4;++i)b.push_back(static_cast<std::uint8_t>(v>>(8*i)));}
void str(Bytes& b,std::string_view s){require(s.size()<=1024,"Quad field too long");word(b,static_cast<std::uint32_t>(s.size()));b.insert(b.end(),s.begin(),s.end());}
std::string_view name(const SymbolMatch& s){auto n=std::string_view(s.name);auto i=n.rfind('_');if(i!=n.npos&&n.size()-i==5&&std::all_of(n.begin()+static_cast<std::ptrdiff_t>(i+1),n.end(),[](char c){return c>='0'&&c<='9';}))n=n.substr(0,i);return n;}
void path_check(std::string_view p){require(!p.empty()&&p.size()<=1024&&p.ends_with(".xbe"),"Invalid quad path");while(!p.empty()){auto n=p.find('/');auto part=p.substr(0,n);require(!part.empty()&&part!="."&&part!="..","Invalid quad path component");for(unsigned char c:part)require(c>=32&&c<127&&c!=':'&&c!=92&&!(c>='A'&&c<='Z'),"Noncanonical quad path");if(n==p.npos)break;p.remove_prefix(n+1);}}
void gate(const Xbe& x,const Analysis& a){require(a.source==x.hash()&&!a.cancelled&&!a.ambiguous&&!a.budget_exhausted&&x.imports_resolved(),"Incomplete quad analysis");for(auto& issue:a.issues){auto i=a.instruction(issue.va);auto b=x.read(issue.va,6);require(issue.kind==IssueKind::unresolved_transfer&&i&&i->flow==Flow::call&&i->size==6&&b&&(*b)[0]==0xff&&(*b)[1]==0x15&&std::any_of(x.imports().begin(),x.imports().end(),[&](auto k){return k.slot==u32(*b,2);}),"Unknown quad control flow");}}
model::QuadDiscovery discover(const Xbe& x,const SymbolScan& scan,const Analysis& a,std::uint32_t shader,std::uint32_t draw,std::stop_token stop){
    gate(x,a);require(scan.source==x.hash()&&std::any_of(scan.helper.begin(),scan.helper.end(),[](auto v){return v!=0;})&&scan.symbols.size()<=65536&&shader!=draw,"Quad symbol scope differs");
    bool sh=false,dr=false;for(auto& s:scan.symbols){if(s.va==shader){require(s.library=="D3D8"&&name(s)=="D3DDevice_SetVertexShader","Conflicting shader symbol");sh=true;}if(s.va==draw){require(s.library=="D3D8"&&name(s)=="D3DDevice_DrawVerticesUP","Conflicting draw symbol");dr=true;}}
    require(sh&&dr&&a.instruction(shader)&&a.instruction(draw),"Missing conventional draw symbols");
    for(auto target:{shader,draw}){
        auto sec=x.section(target);
        require(sec&&sec->preloaded()&&sec->executable(),"Quad target is not preloaded code");
    }
    std::vector<model::DecodedSite> decoded;decoded.reserve(a.instructions.size());for(auto& i:a.instructions){require(!stop.stop_requested(),"Quad discovery cancelled");auto b=x.read(i.va,i.size);require(b.has_value(),"Missing instruction bytes");decoded.push_back({i.va,Bytes(b->begin(),b->end())});}
    model::QuadDiscovery r;try{r=model::discover_quads(decoded,shader,draw);}catch(const std::invalid_argument& e){throw Error(e.what());}
    std::vector<model::QuadLead> accepted;
    for(auto& q:r.leads){
        auto sec=x.section(q.sequence.front());bool valid=sec&&sec->preloaded()&&sec->executable();
        const bool frame=q.storage==model::QuadStorage::frame;
        const bool stack=q.storage!=model::QuadStorage::absolute;
        auto last=a.instruction(q.sequence.back());
        const auto end=last?std::uint64_t(last->va)+last->size:0;
        valid=valid&&last;
        for(auto target:{shader,draw})if(target>=q.sequence.front()&&target<end)valid=false;
        if(!stack){auto data=x.section(q.buffer);valid=valid&&data&&data->preloaded()&&!data->executable()&&(data->flags&1)&&x.read(q.buffer,96)&&x.section(q.buffer+95)==data;}
        std::set<std::uint32_t> allowed{q.sequence[27]};for(auto& s:q.stores)allowed.insert(s.va);
        for(auto va:q.sequence){auto i=a.instruction(va);if(!i||(!frame&&va==x.entry())||x.section(va)!=sec){valid=false;break;}
            if(va==x.entry()&&va!=q.sequence.front())valid=false;
            for(unsigned k=0;k<i->size;++k)for(auto ref:a.incoming(va+k)){
                auto caller=a.instruction(ref.from);auto raw=caller?x.read(caller->va,caller->size):std::nullopt;
                if(!(frame&&va==q.sequence.front()&&k==0&&ref.kind==RefKind::call&&caller&&caller->flow==Flow::call&&caller->target==va&&raw&&raw->size()==5&&(*raw)[0]==0xe8))valid=false;
            }}
        if(!stack)for(unsigned k=0;k<96;++k){for(auto ref:a.incoming(q.buffer+k))if(!allowed.contains(ref.from))valid=false;for(auto imp:x.imports())if(imp.slot==q.buffer+k)valid=false;}
        if(valid)accepted.push_back(q);else ++r.unresolved_draws;
    }
    r.leads=std::move(accepted);return r;
}
}
model::QuadDiscovery discover_xbe_quads(const Xbe& x,const SymbolScan& s,std::uint32_t shader,std::uint32_t draw,const Limits& limits,std::stop_token stop){return discover(x,s,analyze(x,limits,stop),shader,draw,stop);}
QuadExperiment generate_quad_experiment(const Xbe& x,const QuadExperimentReview& r,View base,View hardware,const Limits& limits,std::stop_token stop){
    require(!stop.stop_requested()&&x.bytes().size()<=32u*1024u*1024u&&
        !base.empty()&&base.size()<=256u*1024u&&!hardware.empty()&&hardware.size()<=65536&&
        r.scope.source==x.hash()&&r.scope.configuration==sha256(base)&&r.scope.hardware_profile==sha256(hardware)&&r.abi_reviewed&&r.private_storage_reviewed&&r.consumer_closure_reviewed&&r.effective_state_reviewed&&r.viewport_texture_reviewed&&r.conventions_reviewed,"Reviewed quad scope required");path_check(r.scope.relative_xbe);
    auto a=analyze(x,limits,stop);auto leads=discover(x,r.symbols,a,r.shader_target,r.draw_target,stop);auto it=std::find_if(leads.leads.begin(),leads.leads.end(),[&](auto& q){return q.draw_call==r.draw_call;});require(it!=leads.leads.end()&&*it==r.original,"Exact quad discovery differs");
    const bool frame=it->storage==model::QuadStorage::frame;
    const bool stack=it->storage!=model::QuadStorage::absolute;require(!stack||r.stack_lifetime_reviewed,"Stack lifetime and synchronous vertex consumption review required");
    std::vector<model::QuadEdit> edits;try{edits=model::plan_quad(*it,r.geometry);}catch(const std::invalid_argument& e){throw Error(e.what());}
    std::vector<Recipe> rows;
    for(auto& e:edits){
        auto i=a.instruction(e.original.va);require(i&&i->flow==Flow::normal&&i->imm_size==4&&i->imm_offset==e.original.immediate_offset&&i->size==i->imm_offset+4,"Quad store decode differs");
        auto b=x.read(i->va,i->size);require(b&&(*b)[0]==0xc7&&u32(*b,i->imm_offset)==e.original.bits,"Quad store differs");
        // Discovery already matched the exact addressing form and slot.
        // Independently check the decoded displacement before writing.
        const auto dst=e.original.destination;bool operand=false;
        if(!stack)operand=i->size==10&&(*b)[1]==5&&i->disp_offset==2&&i->disp_size==4&&u32(*b,2)==dst;
        else if(frame){
            const auto disp=std::int64_t(it->frame_base)+dst;
            if(i->size==7)operand=(*b)[1]==0x45&&i->disp_offset==2&&i->disp_size==1&&((*b)[2]<128?int((*b)[2]):int((*b)[2])-256)==disp;
            else if(i->size==10)operand=(*b)[1]==0x85&&i->disp_offset==2&&i->disp_size==4&&std::bit_cast<std::int32_t>(u32(*b,2))==disp;
        }
        else if(i->size==7)operand=(*b)[1]==4&&(*b)[2]==0x24&&dst==0&&!i->disp_size;
        else if(i->size==8)operand=(*b)[1]==0x44&&(*b)[2]==0x24&&i->disp_offset==3&&i->disp_size==1&&(*b)[3]==dst;
        else if(i->size==11)operand=(*b)[1]==0x84&&(*b)[2]==0x24&&i->disp_offset==3&&i->disp_size==4&&u32(*b,3)==dst;
        require(operand,"Quad store operand differs");
        for(auto v:{e.original.bits,e.replacement})require(v<x.base()||std::uint64_t(v)-x.base()>=x.image_size(),"Quad scalar aliases image");
        if(e.original.bits==e.replacement)continue;
        Bytes next(b->begin(),b->begin()+i->imm_offset);word(next,e.replacement);
        rows.push_back({"quad-"+std::to_string(e.original.va),e.original.va,Bytes(b->begin(),b->end()),std::move(next),"quad",{}, {}});
    }
    require(!rows.empty(),"No quad changes");auto tx=detail::apply_transaction(x,x.hash(),rows,true,stop);Xbe y(tx.image);auto after=analyze(y,limits,stop);gate(y,after);require(a.instructions==after.instructions&&a.references==after.references&&a.functions==after.functions&&a.issues==after.issues,"Quad topology differs");
    auto scan=r.symbols;scan.source=y.hash();auto new_leads=discover(y,scan,after,r.shader_target,r.draw_target,stop);auto expected=leads;for(auto& q:expected.leads)if(q.draw_call==r.draw_call)for(unsigned j=0;j<24;++j)q.stores[j].bits=edits[j].replacement;require(expected.leads==new_leads.leads&&expected.unresolved_draws==new_leads.unresolved_draws,"Quad rediscovery differs");
    auto restored=restore(y.bytes(),tx);require(restored.size()==x.bytes().size()&&std::equal(restored.begin(),restored.end(),x.bytes().begin()),"Quad rollback differs");
    Bytes id{'X','B','T','Q','U','A','D',1};for(auto hash:{r.scope.source,r.scope.configuration,r.scope.hardware_profile,r.symbols.helper,tx.candidate,sha256(encode_journal(tx))})id.insert(id.end(),hash.begin(),hash.end());str(id,r.scope.relative_xbe);word(id,static_cast<std::uint32_t>(r.symbols.symbols.size()));for(auto& s:r.symbols.symbols){word(id,s.va);word(id,s.build);str(id,s.library);str(id,s.name);require(id.size()<=8u*1024u*1024u,"Quad symbol inventory exceeds bound");}for(auto n:{r.shader_target,r.draw_target,r.draw_call,r.original.buffer})word(id,n);for(auto rect:{r.geometry.source,r.geometry.target})for(auto n:{rect.x,rect.y,rect.w,rect.h})word(id,n);for(auto ext:{r.geometry.source_texture,r.geometry.target_texture}){word(id,ext.w);word(id,ext.h);}word(id,static_cast<std::uint32_t>(r.geometry.position));word(id,static_cast<std::uint32_t>(r.geometry.uv));for(auto& e:edits){word(id,e.original.va);word(id,e.original.destination);word(id,e.original.bits);word(id,e.replacement);}if(frame){id.insert(id.end(),{'F','R','M',1});word(id,std::bit_cast<std::uint32_t>(it->frame_base));word(id,it->frame_bytes);for(auto& e:edits)word(id,e.original.immediate_offset);}else if(stack){id.insert(id.end(),{'S','T','K',1});for(auto& e:edits)word(id,e.original.immediate_offset);}require(!stop.stop_requested(),"Quad experiment cancelled");return {std::move(tx),sha256(id),std::move(edits)};
}
}
