#include "xbt/research.hpp"
#include <algorithm>
#include <future>
#include <sstream>
namespace xbt {
namespace {
struct References{std::size_t calls{},branches{},memory{},literals{},kernel{};bool cancelled=false;};
References refs(const Analysis& a,std::stop_token stop){
    References r;
    for(auto& v:a.references){
        if(stop.stop_requested()){r.cancelled=true;break;}
        switch(v.kind){
        case RefKind::call:++r.calls;break;
        case RefKind::branch:++r.branches;break;
        case RefKind::absolute_memory:++r.memory;break;
        case RefKind::address_literal:++r.literals;break;
        case RefKind::kernel_slot:++r.kernel;break;
        }
    }return r;
}
struct Control{std::size_t unresolved{},failures{},overlaps{},unmapped{},roots{},partial{};bool cancelled=false;};
Control control(const Analysis& a,std::stop_token stop){
    Control r;
    for(auto& i:a.issues){
        if(stop.stop_requested()){r.cancelled=true;return r;}
        switch(i.kind){
        case IssueKind::unresolved_transfer:++r.unresolved;break;
        case IssueKind::decode_failure:++r.failures;break;
        case IssueKind::overlapping_decode:++r.overlaps;break;
        case IssueKind::unmapped_target:++r.unmapped;break;
        }
    }
    for(auto& f:a.functions){if(stop.stop_requested()){r.cancelled=true;return r;}++r.roots;if(f.partial)++r.partial;}return r;
}
}
Research research(const Xbe& x,const Analysis& a,bool parallel,std::stop_token stop){
    if(x.hash()!=a.source)throw Error("Analysis source identity differs");
    Research out;out.source=x.hash();out.analysis_incomplete=a.cancelled||a.budget_exhausted||a.ambiguous||!a.issues.empty();
    if(stop.stop_requested()){out.cancelled=true;return out;}
    // Futures own worker lifetimes; no detached access to source memory.
    std::future<References> rf;std::future<Control> cf;
    if(parallel){rf=std::async(std::launch::async,[&]{return refs(a,stop);});cf=std::async(std::launch::async,[&]{return control(a,stop);});}
    for(auto& s:x.sections()){
        if(stop.stop_requested()){out.cancelled=true;break;}
        SectionInventory v;v.va=s.va;v.mapped_bytes=std::min(s.rawsize,s.vsize);
        v.zero_fill_bytes=s.vsize-v.mapped_bytes;v.raw_padding_bytes=s.rawsize-v.mapped_bytes;
        v.executable=s.executable();v.preloaded=s.preloaded();
        if(s.rawsize){
            auto digest=section_digest(slice(x.bytes(),s.raw,s.rawsize));
            auto expected=slice(x.bytes(),s.header+36,20);
            v.digest_matches=std::equal(digest.begin(),digest.end(),expected.begin());
        }
        auto first=std::lower_bound(a.instructions.begin(),a.instructions.end(),s.va,[](auto& i,auto va){return i.va<va;});
        for(auto i=first;i!=a.instructions.end()&&std::uint64_t(i->va)<std::uint64_t(s.va)+v.mapped_bytes;++i){
            if(stop.stop_requested()){out.cancelled=true;break;}
            ++v.instruction_count;v.decoded_bytes+=i->size;
        }
        out.sections.push_back(v);
        if(out.cancelled)break;
    }
    auto r=parallel?rf.get():refs(a,stop);
    auto c=parallel?cf.get():control(a,stop);
    out.direct_calls=r.calls;out.branch_refs=r.branches;out.memory_refs=r.memory;
    out.literal_refs=r.literals;out.kernel_refs=r.kernel;
    out.unresolved_transfers=c.unresolved;out.decode_failures=c.failures;out.overlaps=c.overlaps;
    out.unmapped_targets=c.unmapped;out.function_leads=c.roots;out.partial_functions=c.partial;
    out.cancelled=out.cancelled||r.cancelled||c.cancelled||stop.stop_requested();return out;
}
std::string research_json(const Research& r){
    std::ostringstream o;
    o<<"{\"schema\":\"xbetune-native-research-v1\",\"source_sha256\":\""<<hex(r.source)<<"\",\"cancelled\":"<<(r.cancelled?"true":"false")
     <<",\"analysis_incomplete\":"<<(r.analysis_incomplete?"true":"false")<<",\"direct_calls\":"<<r.direct_calls
     <<",\"branch_refs\":"<<r.branch_refs<<",\"memory_refs\":"<<r.memory_refs<<",\"literal_refs\":"<<r.literal_refs
     <<",\"kernel_refs\":"<<r.kernel_refs<<",\"unresolved_transfers\":"<<r.unresolved_transfers<<",\"decode_failures\":"<<r.decode_failures
     <<",\"overlaps\":"<<r.overlaps<<",\"unmapped_targets\":"<<r.unmapped_targets<<",\"function_leads\":"<<r.function_leads
     <<",\"partial_functions\":"<<r.partial_functions<<",\"sections\":[";
    bool first=true;
    for(auto& v:r.sections){
        if(!first)o<<',';first=false;
        o<<"{\"va\":"<<v.va<<",\"mapped_bytes\":"<<v.mapped_bytes<<",\"zero_fill_bytes\":"<<v.zero_fill_bytes
         <<",\"raw_padding_bytes\":"<<v.raw_padding_bytes<<",\"decoded_bytes\":"<<v.decoded_bytes<<",\"instructions\":"<<v.instruction_count
         <<",\"executable\":"<<(v.executable?"true":"false")<<",\"preloaded\":"<<(v.preloaded?"true":"false")
         <<",\"digest_matches\":"<<(v.digest_matches?"true":"false")<<'}';
    }
    o<<"],\"physical_memory_measured\":false,\"patch_eligible\":false}";return o.str();
}
}
