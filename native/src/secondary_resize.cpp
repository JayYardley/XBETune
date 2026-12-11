#include "xbt/secondary_resize.hpp"
#include "patch_internal.hpp"
#include <algorithm>
#include <fstream>
#include <set>
#include <sstream>
namespace xbt {
namespace fs=std::filesystem;
namespace {
constexpr std::size_t image_cap=32u*1024u*1024u,journal_cap=34u*1024u*1024u,manifest_cap=65536;
void require(bool b,const char* s){if(!b)throw Error(s);}
bool nz(View b){return std::any_of(b.begin(),b.end(),[](auto v){return v!=0;});}
bool eq(View a,View b){return a.size()==b.size()&&std::equal(a.begin(),a.end(),b.begin());}
void check(std::stop_token s){require(!s.stop_requested(),"Secondary format cancelled");}
void word(Bytes& b,std::uint32_t n){for(unsigned i=0;i<4;++i)b.push_back(static_cast<std::uint8_t>(n>>(8*i)));}
void field(Bytes& b,View v){b.insert(b.end(),v.begin(),v.end());}
void str(Bytes& b,std::string_view s){require(s.size()<=1024,"Secondary identity field too long");word(b,static_cast<std::uint32_t>(s.size()));b.insert(b.end(),s.begin(),s.end());}

SecondaryFormatSite identity(const SurfaceOrigin& o){return {o.call_va,o.target,o.output_slot,o.width,o.height,o.format};}
std::string_view symbol_name(const SymbolMatch& s){
    auto n=std::string_view(s.name);auto i=n.rfind('_');
    if(i!=n.npos&&n.size()-i==5&&std::all_of(n.begin()+static_cast<std::ptrdiff_t>(i+1),n.end(),[](char c){return c>='0'&&c<='9';}))n=n.substr(0,i);
    return n;
}
void gate(const Xbe& x,const SecondaryResizeReview& r){
    require(x.bytes().size()<=image_cap&&r.scope.source==x.hash()&&r.symbols.source==x.hash()&&nz(r.symbols.helper)&&
        nz(r.scope.hardware_profile)&&nz(r.scope.configuration)&&r.symbols.symbols.size()<=65536&&
        r.private_ownership_reviewed&&r.abi_reviewed&&r.layout_reviewed&&r.viewport_restore_reviewed&&
        r.projection_reviewed&&r.screen_space_reviewed&&r.sampling_consumers_reviewed,"Reviewed resize scope required");
    auto p=std::string_view(r.scope.relative_xbe);require(p.size()<=1024&&p.ends_with(".xbe"),"Invalid resize path");
    while(!p.empty()){
        auto n=p.find('/');auto part=p.substr(0,n);require(!part.empty()&&part!="."&&part!="..","Invalid resize path");
        for(unsigned char v:part)require(v>=32&&v<127&&v!=':'&&v!=92&&!(v>='A'&&v<='Z'),"Noncanonical resize path");
        if(n==p.npos)break;p.remove_prefix(n+1);
    }
    require(r.width>=16&&r.height>=16&&r.width<r.color.width&&r.height<r.color.height&&
        std::uint64_t(r.width)*r.color.height==std::uint64_t(r.height)*r.color.width,"Only same-aspect reductions supported");
}
void clear(const Xbe& x,const Analysis& a,const Instruction& i,const Section* sec){
    require(sec&&sec->preloaded()&&sec->executable()&&x.section(i.va)==sec&&a.covers(i.va,i.size)&&i.va!=x.entry(),"Unqualified resize instruction");
    for(unsigned j=0;j<i.size;++j)require(a.incoming(i.va+j).empty(),"Alternate reference into resize sequence");
}
void scalar(const Xbe& x,const Instruction& i,std::uint32_t v,std::uint32_t old,std::uint32_t next,std::vector<Recipe>& rows){
    auto b=x.read(i.va,i.size);require(b&&i.flow==Flow::normal&&i.imm_offset==v&&i.imm_size==4&&v+4==i.size&&u32(*b,v)==old,"Resize immediate differs");
    require(old<x.base()&&next<x.base(),"Resize scalar overlaps image address space");
    Bytes replacement(b->begin(),b->begin()+v);word(replacement,next);
    rows.push_back({"resize-"+std::to_string(i.va),i.va,Bytes(b->begin(),b->end()),std::move(replacement),"secondary-resize",{},{}});
}
Bytes manifest(const SecondaryResizeExperiment& p,const SecondaryResizeReview& r){
    Bytes b{'X','B','T','S','R','S','Z',1},symbols;
    for(auto& m:r.symbols.symbols){
        word(symbols,m.va);word(symbols,m.build);str(symbols,m.library);str(symbols,m.name);
        require(symbols.size()<=8u*1024u*1024u,"Resize symbol inventory too large");
    }
    for(auto& hash:{r.scope.source,r.scope.hardware_profile,r.scope.configuration,r.symbols.helper,sha256(symbols),p.transaction.candidate,sha256(encode_journal(p.transaction))})field(b,hash);
    str(b,r.scope.relative_xbe);
    auto site=[&](const SecondaryFormatSite& s){for(auto n:{s.call_va,s.target,s.output_slot,s.width,s.height,s.format})word(b,n);};
    site(r.color);word(b,r.depth?1:0);if(r.depth)site(*r.depth);
    for(auto n:{r.binding_call,r.viewport_call,r.viewport_target,r.viewport_slot,r.width,r.height})word(b,n);
    word(b,static_cast<std::uint32_t>(p.writers.size()));for(auto n:p.writers)word(b,n);
    for(auto n:p.nominal_savings){word(b,static_cast<std::uint32_t>(n));word(b,static_cast<std::uint32_t>(n>>32));}
    return b;
}
Bytes read(const fs::path& p,std::size_t cap){
    require(!fs::is_symlink(p)&&fs::is_regular_file(p)&&fs::file_size(p)<=cap,"Missing or oversized secondary artifact");
    auto b=load(p);require(b.size()<=cap,"Secondary artifact changed");return b;
}
void write(const fs::path& p,View b){
    require(!fs::exists(p)&&!fs::is_symlink(p),"Secondary artifact exists");
    std::ofstream f(p,std::ios::binary);require(bool(f)&&bool(f.write(reinterpret_cast<const char*>(b.data()),static_cast<std::streamsize>(b.size()))),"Secondary artifact write failed");
    f.close();require(bool(f)&&eq(read(p,b.size()),b),"Secondary artifact readback differs");
}
}

SecondaryResizeExperiment generate_secondary_resize(const Xbe& x,const SecondaryResizeReview& r,const Limits& limits,std::stop_token stop){
    check(stop);gate(x,r);
    auto graph=discover_graphics(x,r.symbols,limits,stop);
    require(!graph.incomplete&&!graph.cancelled&&!graph.truncated,"Incomplete graphics discovery");
    auto a=analyze(x,limits,stop);require(!a.cancelled&&!a.ambiguous&&!a.budget_exhausted,"Incomplete resize analysis");
    auto binding=std::find_if(graph.bindings.begin(),graph.bindings.end(),[&](auto& b){return b.call_va==r.binding_call;});
    require(binding!=graph.bindings.end()&&binding->color_slot==r.color.output_slot&&!binding->depth_unknown&&
        (r.depth?(!binding->null_depth&&binding->depth_slot==r.depth->output_slot&&r.depth->output_slot!=r.color.output_slot):
        (binding->null_depth&&!binding->depth_slot)),"Exact paired binding required");
    SecondaryResizeExperiment out;out.width=r.width;out.height=r.height;std::vector<Recipe> rows;
    auto resource=[&](const SecondaryFormatSite& s,bool depth){
        auto it=std::find_if(graph.origins.begin(),graph.origins.end(),[&](auto& o){return o.call_va==s.call_va;});
        require(it!=graph.origins.end()&&identity(*it)==s,"Resize origin differs");
        auto& o=*it;auto f=xbox_pixel_format(o.format);
        require(f&&f->role==(depth?SurfaceRole::depth:SurfaceRole::color)&&!o.texture&&!o.ambiguous_slot&&!o.other_decoded_references&&
            !o.releases.empty()&&o.copy_sources.empty()&&o.copy_destinations.empty()&&o.texture_bindings.empty()&&
            o.width==r.color.width&&o.height==r.color.height,"Unqualified resize resource");
        auto& binds=depth?o.depth_bindings:o.color_bindings;auto& other=depth?o.color_bindings:o.depth_bindings;
        require(binds.size()==1&&binds[0]==r.binding_call&&other.empty(),"Resource has other target bindings");
        auto ci=std::lower_bound(a.instructions.begin(),a.instructions.end(),o.call_va,[](auto& i,auto v){return i.va<v;});
        require(ci!=a.instructions.end()&&ci->va==o.call_va&&ci-a.instructions.begin()>=4,"Resize creation arguments unavailable");
        auto sec=x.section(o.call_va);
        for(unsigned k=1;k<=2;++k){
            auto& i=*(ci-k);clear(x,a,i,sec);auto b=x.read(i.va,i.size);
            require(b&&i.size==5&&(*b)[0]==0x68&&i.va+i.size==(ci-k+1)->va,"Resize requires contiguous PUSH imm32 dimensions");
            scalar(x,i,1,k==1?o.width:o.height,k==1?r.width:r.height,rows);
        }
        auto before=surface_cost({o.width,o.height,o.format}),after=surface_cost({r.width,r.height,o.format});
        require(before&&after&&o.nominal_bytes==before->bytes&&before->bytes>after->bytes,"Unknown resize budget");
        out.nominal_savings.push_back(before->bytes-after->bytes);
    };
    resource(r.color,false);if(r.depth)resource(*r.depth,true);
    // Exact one-argument conventional D3D8 SetViewport only. Do not
    // assume LTCG variants or undocumented register conventions.
    bool named=false;
    for(auto& s:r.symbols.symbols)if(s.va==r.viewport_target){
        require(s.library=="D3D8"&&symbol_name(s)=="D3DDevice_SetViewport","Conflicting viewport target symbol");named=true;
    }
    require(named&&a.instruction(r.viewport_target),"Viewport symbol missing");
    auto ci=std::lower_bound(a.instructions.begin(),a.instructions.end(),r.viewport_call,[](auto& i,auto v){return i.va<v;});
    require(ci!=a.instructions.end()&&ci->va==r.viewport_call&&ci-a.instructions.begin()>=8&&ci->flow==Flow::call&&
        ci->target==r.viewport_target&&ci->size==5,"Exact viewport call missing");
    auto cb=x.read(ci->va,5);require(cb&&(*cb)[0]==0xe8,"Viewport not direct");
    auto sec=x.section(ci->va);clear(x,a,*ci,sec);
    auto& bind=*(ci-8);
    require(bind.va==r.binding_call&&bind.flow==Flow::call&&bind.size==5,"Viewport must immediately follow selected binding");
    for(auto i=ci-8;i!=ci;++i)require(i->va+i->size==(i+1)->va,"Noncontiguous binding/viewport group");
    auto& push=*(ci-1);clear(x,a,push,sec);auto pb=x.read(push.va,push.size);
    require(pb&&push.size==5&&(*pb)[0]==0x68&&u32(*pb,1)==r.viewport_slot,"Viewport pointer differs");
    auto slot=x.section(r.viewport_slot);
    require(r.viewport_slot<=0xffffffe7u&&r.viewport_slot%4==0&&slot&&slot->preloaded()&&!slot->executable()&&(slot->flags&1)&&
        x.read(r.viewport_slot,24)&&x.section(r.viewport_slot+23)==slot,"Viewport slot not mapped writable");
    for(auto k:x.imports())require(k.slot<r.viewport_slot||k.slot-r.viewport_slot>=24,"Viewport overlaps import");
    // Reject overlap with any recovered graphics object output slot.
    for(auto& o:graph.origins)require(std::uint64_t(o.output_slot)+4<=r.viewport_slot||o.output_slot>=std::uint64_t(r.viewport_slot)+24,"Viewport overlaps resource slot");
    const std::array<std::uint32_t,6> values{0,0,r.color.width,r.color.height,0,0x3f800000};
    std::array<std::uint32_t,6> stores{};std::set<std::uint32_t> permitted{push.va};
    for(auto i=ci-7;i!=ci-1;++i){
        clear(x,a,*i,sec);auto b=x.read(i->va,i->size);
        require(b&&i->size==10&&i->flow==Flow::normal&&(*b)[0]==0xc7&&(*b)[1]==0x05&&i->disp_offset==2&&i->disp_size==4,"Exact absolute viewport store required");
        auto dest=u32(*b,2);require(dest>=r.viewport_slot&&dest-r.viewport_slot<24&&(dest-r.viewport_slot)%4==0,"Viewport store outside slot");
        auto idx=(dest-r.viewport_slot)/4;
        require(!stores[idx]&&u32(*b,6)==values[idx]&&i->imm_offset==6&&i->imm_size==4,"Viewport not full origin-zero target");
        stores[idx]=i->va;permitted.insert(i->va);
        if(idx==2||idx==3)scalar(x,*i,6,values[idx],idx==2?r.width:r.height,rows);
    }
    for(unsigned i=0;i<24;++i)for(auto ref:a.incoming(r.viewport_slot+i))
        require(permitted.contains(ref.from),"Other decoded viewport slot consumer");
    for(auto ref:a.incoming(r.viewport_target))require(ref.kind==RefKind::call&&a.instruction(ref.from)&&a.instruction(ref.from)->flow==Flow::call,"Nonconventional viewport reference");
    require(rows.size()==(r.depth?6u:4u),"Resize group incomplete");
    for(auto& row:rows)out.writers.push_back(row.va);
    out.transaction=detail::apply_transaction(x,x.hash(),rows,true,stop);
    Xbe y(out.transaction.image);auto updated=analyze(y,limits,stop);
    require(!updated.cancelled&&!updated.ambiguous&&!updated.budget_exhausted&&a.instructions==updated.instructions&&a.references==updated.references&&
        a.functions==updated.functions&&a.issues==updated.issues,"Resize candidate topology differs");
    auto scan=r.symbols;scan.source=y.hash();auto g=discover_graphics(y,scan,limits,stop);
    graph.source=y.hash();
    for(auto& o:graph.origins)if(o.call_va==r.color.call_va||(r.depth&&o.call_va==r.depth->call_va)){
        o.width=r.width;o.height=r.height;o.nominal_bytes=surface_cost({o.width,o.height,o.format})->bytes;
    }
    require(graphics_research_json(graph)==graphics_research_json(g),"Resize candidate graphics inventory differs");
    require(eq(restore(y.bytes(),out.transaction),x.bytes()),"Resize rollback differs");
    out.plan=sha256(manifest(out,r));check(stop);return out;
}
SecondaryResizeExperiment verify_secondary_resize(const fs::path& p,const SecondaryResizeReview& r,const Limits& limits,std::stop_token stop){
    require(!fs::is_symlink(p)&&fs::is_directory(p),"Invalid resize directory");
    auto image=read(p/"candidate.xbe",image_cap),j=read(p/"rollback.xbtj",journal_cap),m=read(p/"resize.xbts",manifest_cap);
    require(eq(read(p/"complete.sha256",32),sha256(m)),"Unsealed resize experiment");
    Xbe original(restore(image,decode_journal(j)));auto v=generate_secondary_resize(original,r,limits,stop);
    require(eq(v.transaction.image,image)&&eq(encode_journal(v.transaction),j)&&eq(manifest(v,r),m),"Resize reconstruction differs");return v;
}
SecondaryResizeExperiment export_secondary_resize(const fs::path& input,const fs::path& p,const SecondaryResizeReview& r,const Limits& limits,std::stop_token stop){
    Xbe original(read(input,image_cap));auto v=generate_secondary_resize(original,r,limits,stop);auto j=encode_journal(v.transaction),m=manifest(v,r);
    check(stop);require(!fs::is_symlink(p)&&fs::create_directory(p),"Choose fresh resize directory");
    write(p/"candidate.xbe",v.transaction.image);write(p/"rollback.xbtj",j);write(p/"resize.xbts",m);
    check(stop);require(sha256(read(input,image_cap))==original.hash(),"Original changed");
    write(p/"complete.sha256",sha256(m));return verify_secondary_resize(p,r,limits,stop);
}
std::string secondary_resize_json(const SecondaryResizeExperiment& r){
    std::ostringstream o;o<<"{\"schema\":\"xbetune-native-secondary-resize-v1\",\"plan\":\""<<hex(r.plan)
        <<"\",\"candidate\":\""<<hex(r.transaction.candidate)<<"\",\"width\":"<<r.width<<",\"height\":"<<r.height
        <<",\"physical_reclamation_verified\":false,\"effective_viewport_verified\":false,\"patch_authorized\":false,\"nominal_savings_bytes\":[";
    bool comma=false;for(auto n:r.nominal_savings){if(comma)o<<',';comma=true;o<<n;}
    o<<"]}";return o.str();
}
}
