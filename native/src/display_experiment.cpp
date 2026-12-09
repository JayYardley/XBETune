#include "xbt/display_experiment.hpp"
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
void check(std::stop_token s){require(!s.stop_requested(),"Display experiment cancelled");}
bool eq(View a,View b){return a.size()==b.size()&&std::equal(a.begin(),a.end(),b.begin());}
bool nz(View b){return std::any_of(b.begin(),b.end(),[](auto v){return v!=0;});}
void word(Bytes& b,std::uint32_t n){for(unsigned i=0;i<4;++i)b.push_back(static_cast<std::uint8_t>(n>>(8*i)));}
void qword(Bytes& b,std::uint64_t n){word(b,static_cast<std::uint32_t>(n));word(b,static_cast<std::uint32_t>(n>>32));}
void append(Bytes& b,View v){b.insert(b.end(),v.begin(),v.end());}
void string_field(Bytes& b,const std::string& s,std::size_t cap){require(s.size()<=cap,"Display identity field exceeds bound");word(b,static_cast<std::uint32_t>(s.size()));b.insert(b.end(),s.begin(),s.end());}
Sha256 scan_id(const SymbolScan& s){
    Bytes b;append(b,s.source);append(b,s.helper);word(b,static_cast<std::uint32_t>(s.symbols.size()));
    for(auto& m:s.symbols){
        word(b,m.va);word(b,m.build);string_field(b,m.library,32);string_field(b,m.name,512);
        require(b.size()<=8u*1024u*1024u,"Symbol identity exceeds budget");
    }
    return sha256(b);
}
void scope_gate(const DisplayReductionReview& r,const Xbe& x){
    require(r.scope.source==x.hash()&&r.symbols.source==x.hash()&&nz(r.symbols.helper)&&nz(r.scope.configuration)&&nz(r.scope.hardware_profile)&&
        r.lifecycle_reviewed&&r.consumers_reviewed&&r.layout_reviewed&&!r.sites.empty()&&r.sites.size()<=128&&
        r.symbols.symbols.size()<=65536,"Reviewed scoped display experiment required");
    auto path=std::string_view(r.scope.relative_xbe);
    require(!path.empty()&&path.size()<=1024&&path.ends_with(".xbe"),"Invalid display scope");
    while(!path.empty()){
        auto slash=path.find('/');auto part=path.substr(0,slash);
        require(!part.empty()&&part!="."&&part!="..","Invalid display path");
        for(unsigned char ch:part)require(ch>=32&&ch<=126&&ch!=':'&&ch!=92&&!(ch>='A'&&ch<='Z'),"Noncanonical display path");
        if(slash==std::string_view::npos)break;path.remove_prefix(slash+1);
    }
    switch(r.reduction){
    case DisplayReduction::one_fewer_buffer:require(r.buffer_indices_timing_reviewed,"Backbuffer indices and timing review required");break;
    case DisplayReduction::no_multisampling:require(r.resolve_reviewed,"Paired surface and resolve review required");break;
    case DisplayReduction::color16:require(r.color_alpha_dither_reviewed,"Color layout, alpha and dithering review required");break;
    case DisplayReduction::depth16:require(r.depth_stencil_precision_reviewed,"Depth/stencil consumer and precision review required");break;
    default:throw Error("Unknown display reduction");
    }
}
std::array<std::uint32_t,13> fields(const DeviceRequest& q){
    require(q.complete_fields&&q.fields.size()==13,"Incomplete display fields");
    std::array<std::uint32_t,13> v{};
    for(std::size_t i=0;i<v.size();++i){require(q.fields[i].offset==i*4,"Unexpected display field order");v[i]=q.fields[i].value;}
    require((v[10]&0x60)!=0x60&&v[8]<=1,"Ambiguous display flags");return v;
}
std::pair<std::size_t,std::uint32_t> choice(const DisplayReductionReview& r,const std::array<std::uint32_t,13>& v){
    switch(r.reduction){
    case DisplayReduction::one_fewer_buffer:
        require(v[3]>=2&&v[3]<=3,"No eligible backbuffer reduction");return {3,v[3]-1};
    case DisplayReduction::no_multisampling:
        require(v[4]!=0x11,"Already non-multisampled");return {4,0x11};
    case DisplayReduction::color16:
        switch(v[2]){
        case 0x06:case 0x07:return {2,0x05};
        case 0x12:case 0x1e:return {2,0x11};
        default:throw Error("Unknown or non-32-bit color format");
        }
    case DisplayReduction::depth16:
        require(v[8]==1,"No automatic depth buffer");
        switch(v[9]){
        case 0x2a:case 0x2b:case 0x2e:case 0x2f:return {9,v[9]+2};
        default:throw Error("Unknown or non-32-bit depth format");
        }
    default:throw Error("Unknown reduction");
    }
}
std::uint64_t cost(const std::array<std::uint32_t,13>& v){
    DisplayBudget d;d.color.width=v[0];d.color.height=v[1];d.color.format=v[2];d.backbuffers=v[3];d.color.sample_mode=v[4];
    d.auto_depth=v[8]!=0;d.depth_format=v[9];
    auto c=display_cost(d);require(c&&c->depth_bytes,"Unknown nominal color/depth budget");return c->known_bytes;
}
bool exact_store(const Instruction& i,View b){
    if(i.flow!=Flow::normal||b.size()!=i.size||b.size()<6||b[0]!=0xc7||
        (b[1]&0x38)||i.imm_size!=4||std::size_t(i.imm_offset)+4!=b.size())return false;
    // Match the same six unprefixed memory shapes as device_request.cpp.
    switch(b[1]){
    case 0x05:case 0x85:return i.imm_offset==6&&i.disp_size==4&&i.disp_offset==2;
    case 0x45:return i.imm_offset==3&&i.disp_size==1&&i.disp_offset==2;
    case 0x04:return i.imm_offset==3&&b[2]==0x24&&i.disp_size==0;
    case 0x44:return i.imm_offset==4&&b[2]==0x24&&i.disp_size==1&&i.disp_offset==3;
    case 0x84:return i.imm_offset==7&&b[2]==0x24&&i.disp_size==4&&i.disp_offset==3;
    default:return false;
    }
}
Bytes identity(const DisplayExperiment& p,const DisplayReductionReview& r){
    Bytes b{'X','B','T','D','I','S','P',1};
    for(auto& hash:{r.scope.source,r.scope.hardware_profile,r.scope.configuration,scan_id(r.symbols),p.transaction.candidate,sha256(encode_journal(p.transaction))})append(b,hash);
    string_field(b,r.scope.relative_xbe,1024);word(b,static_cast<std::uint32_t>(p.reduction));word(b,static_cast<std::uint32_t>(p.sites.size()));
    for(auto& s:p.sites){
        for(auto v:{s.call_va,s.target,s.writer_va,s.field_offset,s.before,s.after})word(b,v);
        qword(b,s.nominal_before);qword(b,s.nominal_after);
        for(auto v:s.expected_fields)word(b,v);
    }
    qword(b,p.minimum_nominal_saving);require(b.size()<=manifest_cap,"Display manifest exceeds bound");return b;
}
Bytes read(const fs::path& p,std::size_t cap){
    require(!fs::is_symlink(p)&&fs::is_regular_file(p)&&fs::file_size(p)<=cap,"Missing or oversized display artifact");
    auto b=load(p);require(b.size()<=cap,"Display artifact changed");return b;
}
void write(const fs::path& p,View b){
    require(!fs::exists(p)&&!fs::is_symlink(p),"Display artifact exists");
    std::ofstream f(p,std::ios::binary);require(bool(f)&&bool(f.write(reinterpret_cast<const char*>(b.data()),static_cast<std::streamsize>(b.size()))),"Display artifact write failed");
    f.close();require(bool(f)&&eq(read(p,b.size()),b),"Display artifact readback differs");
}
}
DisplayExperiment generate_display_experiment(const Xbe& x,const DisplayReductionReview& review,const Limits& limits,std::stop_token stop){
    check(stop);scope_gate(review,x);require(x.bytes().size()<=image_cap,"Display source exceeds budget");
    auto discovered=discover_device_requests(x,review.symbols,limits,stop);
    require(!discovered.incomplete&&!discovered.cancelled&&!discovered.truncated&&discovered.requests.size()==review.sites.size(),
        "All discovered device requests must be independently reviewed");
    auto a=analyze(x,limits,stop);require(!a.cancelled&&!a.budget_exhausted&&!a.ambiguous,"Display analysis incomplete");
    DisplayExperiment out;out.reduction=review.reduction;std::vector<Recipe> rows;std::set<std::uint32_t> writers;
    for(std::size_t n=0;n<discovered.requests.size();++n){
        check(stop);auto& q=discovered.requests[n];auto& v=review.sites[n];
        auto before=fields(q);
        require(v.call_va==q.call_va&&v.target==q.target&&v.fields==before,"Exact reviewed display request differs");
        auto [idx,value]=choice(review,before);auto after=before;after[idx]=value;
        auto old_cost=cost(before),new_cost=cost(after);require(new_cost<old_cost,"No positive nominal request reduction");
        auto writer=q.fields[idx].writer_va;auto i=a.instruction(writer);auto sec=x.section(writer);
        require(writers.insert(writer).second&&i&&sec&&sec->executable()&&sec->preloaded()&&a.covers(writer,i->size)&&writer!=x.entry(),"Display writer missing or shared");
        auto old=x.read(writer,i->size);require(old&&exact_store(*i,*old)&&u32(*old,i->imm_offset)==before[idx],"Display store encoding differs");
        for(std::uint32_t j=0;j<i->size;++j)require(a.incoming(writer+j).empty(),"Alternate reference into display store");
        Bytes replacement(old->begin(),old->begin()+i->imm_offset);word(replacement,value);
        rows.push_back({"display-"+std::to_string(q.call_va),writer,Bytes(old->begin(),old->end()),std::move(replacement),"display-reduction",{},{}});
        out.sites.push_back({q.call_va,q.target,writer,static_cast<std::uint32_t>(idx*4),before[idx],value,old_cost,new_cost,after});
        auto saved=old_cost-new_cost;
        out.minimum_nominal_saving=n?std::min(out.minimum_nominal_saving,saved):saved;
    }
    out.transaction=detail::apply_transaction(x,x.hash(),rows,true,stop);
    Xbe candidate(out.transaction.image);auto updated=analyze(candidate,limits,stop);
    require(!updated.cancelled&&!updated.budget_exhausted&&!updated.ambiguous&&a.instructions==updated.instructions&&
        a.references==updated.references&&a.functions==updated.functions&&a.issues==updated.issues,"Display candidate topology differs");
    auto scan=review.symbols;scan.source=candidate.hash();auto result=discover_device_requests(candidate,scan,limits,stop);
    require(!result.incomplete&&result.requests.size()==out.sites.size(),"Candidate device inventory differs");
    for(std::size_t n=0;n<out.sites.size();++n){
        auto& q=result.requests[n];auto& p=discovered.requests[n];auto& v=out.sites[n];
        require(q.call_va==v.call_va&&q.target==v.target&&q.api==p.api&&q.base==p.base&&q.location==p.location&&fields(q)==v.expected_fields,
            "Candidate request differs outside selected field");
        for(std::size_t j=0;j<13;++j)require(q.fields[j].writer_va==p.fields[j].writer_va,"Candidate writer placement differs");
        require(q.budget&&q.budget->known_bytes==v.nominal_after,"Candidate nominal budget differs");
    }
    require(eq(restore(candidate.bytes(),out.transaction),x.bytes()),"Display rollback differs");
    out.plan=sha256(identity(out,review));check(stop);return out;
}
DisplayExperiment verify_display_experiment(const fs::path& p,const DisplayReductionReview& review,const Limits& limits,std::stop_token stop){
    require(!fs::is_symlink(p)&&fs::is_directory(p),"Invalid display experiment directory");
    auto image=read(p/"candidate.xbe",image_cap),journal=read(p/"rollback.xbtj",journal_cap),m=read(p/"display.xbtd",manifest_cap);
    require(eq(read(p/"complete.sha256",32),sha256(m)),"Unsealed display experiment");
    Xbe x(restore(image,decode_journal(journal)));auto r=generate_display_experiment(x,review,limits,stop);
    require(eq(r.transaction.image,image)&&eq(encode_journal(r.transaction),journal)&&eq(identity(r,review),m),"Display experiment reconstruction differs");return r;
}
DisplayExperiment export_display_experiment(const fs::path& original,const fs::path& p,const DisplayReductionReview& review,const Limits& limits,std::stop_token stop){
    Xbe x(read(original,image_cap));auto r=generate_display_experiment(x,review,limits,stop);
    auto j=encode_journal(r.transaction),m=identity(r,review);
    check(stop);require(!fs::is_symlink(p)&&fs::create_directory(p),"Choose fresh display directory");
    write(p/"candidate.xbe",r.transaction.image);write(p/"rollback.xbtj",j);write(p/"display.xbtd",m);
    check(stop);require(sha256(read(original,image_cap))==x.hash(),"Original display source changed");
    write(p/"complete.sha256",sha256(m));return verify_display_experiment(p,review,limits,stop);
}
std::string display_experiment_json(const DisplayExperiment& r){
    std::ostringstream o;o<<"{\"schema\":\"xbetune-native-display-experiment-v1\",\"plan\":\""<<hex(r.plan)
        <<"\",\"source_sha256\":\""<<hex(r.transaction.source)<<"\",\"candidate_sha256\":\""<<hex(r.transaction.candidate)
        <<"\",\"reduction\":"<<static_cast<unsigned>(r.reduction)<<",\"minimum_nominal_saving_bytes\":"<<r.minimum_nominal_saving
        <<",\"physical_reclamation_verified\":false,\"scanout_verified\":false,\"patch_authorized\":false,\"requests\":[";
    bool comma=false;for(auto& s:r.sites){
        if(comma)o<<',';comma=true;
        o<<"{\"call_va\":"<<s.call_va<<",\"writer_va\":"<<s.writer_va<<",\"field_offset\":"<<s.field_offset
         <<",\"before\":"<<s.before<<",\"after\":"<<s.after<<",\"nominal_before_bytes\":"<<s.nominal_before
         <<",\"nominal_after_bytes\":"<<s.nominal_after<<'}';
    }
    o<<"]}";return o.str();
}
DisplayObservation compare_display_observations(const DisplayExperiment& p,const ProbeReport& report,bool trial){
    DisplayObservation out;
    require(report.intended.scope.source==(trial?p.transaction.candidate:p.transaction.source)&&report.mailbox_report&&report.sequence==1,
        "Display report raw source or format differs");
    for(auto& s:p.sites){
        auto expected=s.expected_fields;
        require(s.field_offset%4==0&&s.field_offset/4<13,"Invalid display field");
        if(!trial)expected[s.field_offset/4]=s.before;
        const ProbeObservation* found=nullptr;
        for(auto& row:report.observations)if(row.spec.kind==ProbeKind::device&&row.spec.site==s.call_va){
            require(!found,"Duplicate device observation");found=&row;
        }
        if(!found||found->acquisition!=ProbeAcquisition::publication||!found->generation){++out.missing;continue;}
        auto d=std::get_if<DeviceSnapshot>(&found->value);
        if(!d||!d->coherent||!d->usable||d->pending||!d->result||!d->completed||d->fields.size()!=13){++out.missing;continue;}
        if(*d->result&0x80000000u){++out.failed;continue;}
        bool same=true;for(std::size_t i=0;i<13;++i)same=same&&d->fields[i].offset==4*i&&d->fields[i].value==expected[i];
        if(same)++out.matched;else ++out.different;
    }
    out.all_requests_observed=!p.sites.empty()&&out.matched==p.sites.size();return out;
}
}
