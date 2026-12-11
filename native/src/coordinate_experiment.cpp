#include "xbt/coordinate_experiment.hpp"
#include <algorithm>
#include <bit>
#include <string_view>
namespace xbt {
namespace {
void require(bool b,const char* why){if(!b)throw Error(why);}
void word(Bytes& b,std::uint32_t v){for(unsigned i=0;i<4;++i)b.push_back(static_cast<std::uint8_t>(v>>(8*i)));}
void real(Bytes& b,double v){auto n=std::bit_cast<std::uint64_t>(v);word(b,static_cast<std::uint32_t>(n));word(b,static_cast<std::uint32_t>(n>>32));}
void extent(Bytes& b,model::Extent e){word(b,e.w);word(b,e.h);}
void rect(Bytes& b,model::Rect r){for(auto n:{r.x,r.y,r.w,r.h})word(b,n);}
void raster(Bytes& b,model::Raster r){extent(b,r.pixels);real(b,r.display_aspect);}
void path_check(std::string_view p){require(!p.empty()&&p.size()<=1024&&p.ends_with(".xbe"),"Invalid coordinate path");
    while(!p.empty()){auto n=p.find('/');auto part=p.substr(0,n);require(!part.empty()&&part!="."&&part!="..","Invalid coordinate path component");
        for(unsigned char c:part)require(c>=32&&c<127&&c!=':'&&c!=92&&!(c>='A'&&c<='Z'),"Noncanonical coordinate path");
        if(n==p.npos)break;
        p.remove_prefix(n+1);}}
}
CoordinateExperiment generate_coordinate_experiment(const Xbe& x,const CoordinateExperimentReview& r,View base,View hardware,const Limits& limits,std::stop_token stop){
    require(!stop.stop_requested()&&x.bytes().size()<=32u*1024u*1024u&&
        !base.empty()&&base.size()<=256u*1024u&&!hardware.empty()&&hardware.size()<=65536,
        "Coordinate local input bounds differ");
    require(!stop.stop_requested()&&x.hash()==r.scope.source&&sha256(base)==r.scope.configuration&&sha256(hardware)==r.scope.hardware_profile&&
        r.role_reviewed&&r.consumer_closure_reviewed&&r.mode_coverage_reviewed&&r.conventions_reviewed&&r.projection_input_reviewed,
        "Reviewed coordinate scope required");path_check(r.scope.relative_xbe);
    model::CoordinatePlan plan;try{plan=model::plan_coordinates(r.groups);}catch(const std::invalid_argument& e){throw Error(e.what());}
    require(plan.changes>0,"No coordinate edits required");auto a=analyze(x,limits,stop);
    require(!a.cancelled&&!a.ambiguous&&!a.budget_exhausted,"Incomplete coordinate analysis");
    std::vector<Recipe> recipes;for(auto& e:plan.sites){
        require(!stop.stop_requested(),"Coordinate experiment cancelled");auto i=a.instruction(e.va);auto s=x.section(e.va);auto b=x.read(e.va,5);
        require(i&&s&&s->executable()&&s->preloaded()&&a.covers(e.va,5)&&i->flow==Flow::normal&&i->size==5&&i->imm_offset==1&&i->imm_size==4&&
            b&&std::equal(b->begin(),b->end(),e.before.begin()),"Coordinate instruction differs");
        for(unsigned j=0;j<5;++j)require(a.incoming(e.va+j).empty(),"Alternate reference to coordinate site");
        for(auto bytes:{e.before,e.after}){auto value=u32(bytes,1);require(value<x.base()||std::uint64_t(value)-x.base()>=x.image_size(),"Coordinate immediate aliases image");}
        if(e.changed())recipes.push_back({"coordinate-"+std::to_string(e.va),e.va,Bytes(e.before.begin(),e.before.end()),Bytes(e.after.begin(),e.after.end()),"coordinates",{}, {}});
    }
    auto tx=apply_immediate_experiment(x,x.hash(),recipes,limits,stop);Xbe candidate(tx.image);
    for(auto& e:plan.sites){auto b=candidate.read(e.va,5);require(b&&std::equal(b->begin(),b->end(),e.after.begin()),"Coordinate readback differs");}
    auto restored=restore(candidate.bytes(),tx);require(restored.size()==x.bytes().size()&&std::equal(restored.begin(),restored.end(),x.bytes().begin()),"Coordinate rollback differs");
    // Domain-separated exact plan identity includes all groups, context,
    // unchanged members and the reversible journal. No runtime attestation.
    Bytes id{'X','B','T','C','O','O','R',1};for(auto hash:{r.scope.source,r.scope.configuration,r.scope.hardware_profile,tx.candidate,sha256(encode_journal(tx))})id.insert(id.end(),hash.begin(),hash.end());
    word(id,static_cast<std::uint32_t>(r.scope.relative_xbe.size()));id.insert(id.end(),r.scope.relative_xbe.begin(),r.scope.relative_xbe.end());
    word(id,static_cast<std::uint32_t>(r.groups.size()));for(auto& g:r.groups){word(id,static_cast<std::uint32_t>(g.kind));word(id,static_cast<std::uint32_t>(g.convention));raster(id,g.source);raster(id,g.target);rect(id,g.source_viewport);rect(id,g.target_viewport);extent(id,g.source_texture);extent(id,g.target_texture);real(id,g.anchor.x);real(id,g.anchor.y);word(id,static_cast<std::uint32_t>(g.sites.size()));for(auto& s:g.sites){word(id,s.va);id.insert(id.end(),s.expected.begin(),s.expected.end());}}
    require(!stop.stop_requested(),"Coordinate experiment cancelled");return {std::move(tx),sha256(id),std::move(plan)};
}
}
