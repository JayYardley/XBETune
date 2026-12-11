#include "xbt/secondary_format.hpp"
#include "xbt/patch.hpp"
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
void gate(const Xbe& x,const SecondaryFormatReview& r){
    require(x.bytes().size()<=image_cap&&r.scope.source==x.hash()&&r.symbols.source==x.hash()&&nz(r.symbols.helper)&&
        nz(r.scope.hardware_profile)&&nz(r.scope.configuration)&&r.private_secondary_reviewed&&r.ownership_reviewed&&
        r.consumers_reviewed&&r.layout_reviewed&&!r.sites.empty()&&r.sites.size()<=32&&r.symbols.symbols.size()<=65536,
        "Reviewed secondary resource scope required");
    auto p=std::string_view(r.scope.relative_xbe);
    require(p.size()<=1024&&p.ends_with(".xbe"),"Invalid secondary scope path");
    while(!p.empty()){
        auto n=p.find('/');auto part=p.substr(0,n);
        require(!part.empty()&&part!="."&&part!="..","Invalid secondary scope path");
        for(unsigned char v:part)require(v>=32&&v<127&&v!=':'&&v!=92&&!(v>='A'&&v<='Z'),"Noncanonical secondary path");
        if(n==p.npos)break;p.remove_prefix(n+1);
    }
}
std::uint32_t format(const SurfaceOrigin& o,const SecondaryFormatReview& r){
    require(!o.texture&&!o.ambiguous_slot&&!o.other_decoded_references&&!o.releases.empty()&&
        o.copy_sources.empty()&&o.copy_destinations.empty()&&o.texture_bindings.empty(),"Unqualified private surface consumers");
    if(o.color_bindings.empty()==o.depth_bindings.empty())throw Error("Secondary resource role ambiguous or unbound");
    if(!o.color_bindings.empty()){
        require(r.color_alpha_dither_reviewed,"Color format review required");
        if(o.format==6||o.format==7)return 5;
        if(o.format==0x12||o.format==0x1e)return 0x11;
    }else{
        require(r.depth_stencil_precision_reviewed,"Depth and stencil review required");
        if(o.format==0x2a||o.format==0x2b||o.format==0x2e||o.format==0x2f)return o.format+2;
    }
    throw Error("Unsupported secondary format reduction");
}
SecondaryFormatSite identity(const SurfaceOrigin& o){return {o.call_va,o.target,o.output_slot,o.width,o.height,o.format};}
bool same_origin(const SurfaceOrigin& a,const SurfaceOrigin& b){
    return identity(a)==identity(b)&&a.nominal_bytes==b.nominal_bytes&&a.ambiguous_slot==b.ambiguous_slot&&
        a.other_decoded_references==b.other_decoded_references&&a.texture==b.texture&&a.levels==b.levels&&a.usage==b.usage&&a.pool==b.pool&&
        a.color_bindings==b.color_bindings&&a.depth_bindings==b.depth_bindings&&a.copy_sources==b.copy_sources&&
        a.copy_destinations==b.copy_destinations&&a.releases==b.releases&&a.texture_bindings==b.texture_bindings;
}
Bytes manifest(const SecondaryFormatExperiment& p,const SecondaryFormatReview& r){
    Bytes b{'X','B','T','S','F','M','T',1},symbols;
    for(auto& m:r.symbols.symbols){
        word(symbols,m.va);word(symbols,m.build);str(symbols,m.library);str(symbols,m.name);
        require(symbols.size()<=8u*1024u*1024u,"Secondary symbol inventory too large");
    }
    for(auto& hash:{r.scope.source,r.scope.hardware_profile,r.scope.configuration,r.symbols.helper,sha256(symbols),p.transaction.candidate,sha256(encode_journal(p.transaction))})field(b,hash);
    str(b,r.scope.relative_xbe);word(b,static_cast<std::uint32_t>(p.edits.size()));
    for(auto& v:p.edits){auto& s=v.original;
        for(auto n:{s.call_va,s.target,s.output_slot,s.width,s.height,s.format,v.writer_va,v.new_format})word(b,n);
        word(b,static_cast<std::uint32_t>(v.nominal_saving));word(b,static_cast<std::uint32_t>(v.nominal_saving>>32));
    }
    require(b.size()<=manifest_cap,"Secondary manifest too large");return b;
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
SecondaryFormatExperiment generate_secondary_format_experiment(const Xbe& x,const SecondaryFormatReview& r,const Limits& limits,std::stop_token stop){
    check(stop);gate(x,r);
    auto graph=discover_graphics(x,r.symbols,limits,stop);require(!graph.incomplete,"Incomplete graphics discovery");
    auto a=analyze(x,limits,stop);SecondaryFormatExperiment out;std::vector<Recipe> rows;std::set<std::uint32_t> sites,writers;
    for(auto& review:r.sites){
        check(stop);require(sites.insert(review.call_va).second,"Duplicate secondary site");
        auto it=std::find_if(graph.origins.begin(),graph.origins.end(),[&](auto& o){return o.call_va==review.call_va;});
        require(it!=graph.origins.end()&&identity(*it)==review,"Exact secondary creation differs");
        auto& o=*it;auto replacement=format(o,r);
        auto ci=std::lower_bound(a.instructions.begin(),a.instructions.end(),o.call_va,[](auto& i,auto va){return i.va<va;});
        require(ci!=a.instructions.end()&&ci->va==o.call_va&&ci-a.instructions.begin()>=4,"Missing surface arguments");
        // CreateImageSurface(width,height,format,output): reverse PUSH
        // order; format is the third instruction preceding the call.
        auto& ins=*(ci-3);auto old=x.read(ins.va,ins.size);
        require(old&&writers.insert(ins.va).second&&ins.imm_offset==1&&
            ((ins.size==5&&(*old)[0]==0x68&&u32(*old,1)==o.format)||
             (ins.size==2&&(*old)[0]==0x6a&&(*old)[1]==o.format&&replacement<128)),"Exact surface format PUSH differs");
        for(unsigned j=0;j<ins.size;++j)require(a.incoming(ins.va+j).empty(),"Alternate reference to surface format");
        Bytes next{(*old)[0]};if(ins.size==5)word(next,replacement);else next.push_back(static_cast<std::uint8_t>(replacement));
        auto before=surface_cost({o.width,o.height,o.format}),after=surface_cost({o.width,o.height,replacement});
        require(before&&after&&o.nominal_bytes==before->bytes&&before->bytes>after->bytes,"Unknown or nonpositive secondary saving");
        rows.push_back({"secondary-"+std::to_string(o.call_va),ins.va,Bytes(old->begin(),old->end()),std::move(next),"secondary-format",{},{}});
        out.edits.push_back({review,ins.va,replacement,before->bytes-after->bytes});
    }
    out.transaction=apply_immediate_experiment(x,x.hash(),rows,limits,stop);
    Xbe y(out.transaction.image);auto scan=r.symbols;scan.source=y.hash();auto g=discover_graphics(y,scan,limits,stop);
    require(!g.incomplete&&g.origins.size()==graph.origins.size()&&g.bindings.size()==graph.bindings.size(),"Secondary candidate inventory differs");
    for(std::size_t i=0;i<graph.origins.size();++i){
        auto expected=graph.origins[i];
        for(auto& edit:out.edits)if(edit.original.call_va==expected.call_va){
            expected.format=edit.new_format;expected.nominal_bytes=surface_cost({expected.width,expected.height,expected.format})->bytes;
        }
        require(same_origin(expected,g.origins[i]),"Secondary consumer or resource differs");
    }
    for(std::size_t i=0;i<g.bindings.size();++i){
        auto& p=graph.bindings[i];auto& q=g.bindings[i];
        require(p.call_va==q.call_va&&p.color_slot==q.color_slot&&p.depth_slot==q.depth_slot&&p.null_depth==q.null_depth&&p.depth_unknown==q.depth_unknown,"Secondary binding differs");
    }
    require(eq(restore(y.bytes(),out.transaction),x.bytes()),"Secondary rollback differs");
    out.plan=sha256(manifest(out,r));check(stop);return out;
}
SecondaryFormatExperiment verify_secondary_format_experiment(const fs::path& p,const SecondaryFormatReview& r,const Limits& limits,std::stop_token stop){
    require(!fs::is_symlink(p)&&fs::is_directory(p),"Invalid secondary directory");
    auto image=read(p/"candidate.xbe",image_cap),j=read(p/"rollback.xbtj",journal_cap),m=read(p/"secondary.xbts",manifest_cap);
    require(eq(read(p/"complete.sha256",32),sha256(m)),"Unsealed secondary experiment");
    Xbe original(restore(image,decode_journal(j)));auto v=generate_secondary_format_experiment(original,r,limits,stop);
    require(eq(v.transaction.image,image)&&eq(encode_journal(v.transaction),j)&&eq(manifest(v,r),m),"Secondary reconstruction differs");return v;
}
SecondaryFormatExperiment export_secondary_format_experiment(const fs::path& input,const fs::path& p,const SecondaryFormatReview& r,const Limits& limits,std::stop_token stop){
    Xbe original(read(input,image_cap));auto v=generate_secondary_format_experiment(original,r,limits,stop);auto j=encode_journal(v.transaction),m=manifest(v,r);
    require(!fs::is_symlink(p)&&fs::create_directory(p),"Choose fresh secondary directory");
    write(p/"candidate.xbe",v.transaction.image);write(p/"rollback.xbtj",j);write(p/"secondary.xbts",m);
    check(stop);require(sha256(read(input,image_cap))==original.hash(),"Original changed");
    write(p/"complete.sha256",sha256(m));return verify_secondary_format_experiment(p,r,limits,stop);
}
std::string secondary_format_json(const SecondaryFormatExperiment& r){
    std::ostringstream o;o<<"{\"schema\":\"xbetune-native-secondary-format-v1\",\"plan\":\""<<hex(r.plan)
        <<"\",\"candidate\":\""<<hex(r.transaction.candidate)<<"\",\"physical_reclamation_verified\":false,\"patch_authorized\":false,\"edits\":[";
    bool comma=false;for(auto& v:r.edits){if(comma)o<<',';comma=true;
        o<<"{\"call_va\":"<<v.original.call_va<<",\"writer_va\":"<<v.writer_va<<",\"old_format\":"<<v.original.format
         <<",\"new_format\":"<<v.new_format<<",\"nominal_saving_bytes\":"<<v.nominal_saving<<'}';
    }
    o<<"]}";return o.str();
}
}
