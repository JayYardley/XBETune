#include "xbt/monitor.hpp"
#include <algorithm>
#include <sstream>
namespace xbt {
namespace {
void require(bool b,const char* why){if(!b)throw Error(why);}
std::string folded(std::string s){for(auto& c:s)if(c>='A'&&c<='Z')c=static_cast<char>(c+32);return s;}
Bytes local(const std::filesystem::path& p,std::size_t cap){
    require(!std::filesystem::is_symlink(p)&&std::filesystem::is_regular_file(p)&&std::filesystem::file_size(p)<=cap,"Missing or oversized local diagnostic artifact");
    auto b=load(p);require(b.size()<=cap,"Local diagnostic artifact changed");return b;
}
}
CaptureProof capture_diagnostic(Monitor& m,const std::filesystem::path& dir,const DiagnosticRequest& req,
                              std::string_view expected,const Limits& limits,std::stop_token stop,std::span<const LiveCodeCheck> extra){
    auto path=folded(console_path(expected));
    auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(120);
    auto budget=[&]{require(!stop.stop_requested()&&std::chrono::steady_clock::now()<deadline,"Capture cancelled or deadline exceeded");};
    Xbe candidate(local(dir/"default.xbe",32u*1024u*1024u));
    auto journal=decode_journal(local(dir/"diagnostic.xbtj",34u*1024u*1024u));
    Xbe storage(restore(candidate.bytes(),journal));
    auto receipt=local(dir/"workspace.xbtw",96u*1024u);
    // Rebuild exact experiment. Manifest JSON and arbitrary addresses are never used.
    auto result=install_diagnostic(storage,receipt,req,limits,stop);
    require(result.transaction.candidate==candidate.hash()&&encode_journal(result.transaction)==encode_journal(journal),"Local diagnostic reconstruction differs");
    require(extra.size()<=16,"Too many extra live code checks");
    for(auto& e:extra){
        auto v=candidate.read(e.va,e.expected.size());auto section=candidate.section(e.va);
        require(!e.expected.empty()&&e.expected.size()<=16&&section&&section->executable()&&section->preloaded()&&v&&
            std::equal(v->begin(),v->end(),e.expected.begin()),"Extra live code check differs from candidate");
    }
    budget();auto running=m.running_image();
    require(folded(running)==path,"Running title differs");
    budget();auto regions=m.regions();
    auto check=[&]{budget();require(folded(m.running_image())==path,"Running title changed");};
    auto read=[&](std::uint32_t va,std::size_t n){
        Bytes b;for(std::size_t i=0;i<n;i+=64){
            budget();
            auto v=m.memory(va+static_cast<std::uint32_t>(i),std::min<std::size_t>(64,n-i),regions);b.insert(b.end(),v.begin(),v.end());
        }return b;
    };
    auto signatures=[&]{
        check();
        for(auto& c:result.transaction.journal){
            if(c.offset<candidate.headers())continue; // section digest, not live code
            auto va=candidate.address(c.offset,c.after.size());
            require(va&&candidate.section(*va)&&candidate.section(*va)->executable(),"Unexpected diagnostic change");
            require(read(*va,c.after.size())==c.after,"Live diagnostic code differs");
        }
        for(auto& e:extra)require(read(e.va,e.expected.size())==e.expected,"Live reviewed code differs");
        check();
    };
    check();require(m.running_hash(running,candidate.bytes().size())==candidate.hash(),"Running XBE disk identity differs");
    signatures();auto first=read(result.state_va,result.state_bytes);auto second=read(result.state_va,result.state_bytes);signatures();
    require(m.running_hash(running,candidate.bytes().size())==candidate.hash(),"Running XBE disk identity differs at end");
    signatures();
    budget();CaptureProof proof;proof.source=req.original_source;proof.candidate=candidate.hash();
    proof.state_va=result.state_va;proof.state_bytes=result.state_bytes;
    if(req.mode==DiagnosticMode::counter){proof.coherent=first==second;if(proof.coherent)proof.counter=u32(first,0);}
    else{proof.metrics=coherent_metrics(first,second);proof.coherent=proof.metrics.has_value();}
    return proof;
}
std::string capture_json(const CaptureProof& p){
    std::ostringstream o;o<<"{\"schema\":\"xbetune-native-capture-v1\",\"source_sha256\":\""<<hex(p.source)
     <<"\",\"candidate_sha256\":\""<<hex(p.candidate)<<"\",\"coherent\":"<<(p.coherent?"true":"false")
     <<",\"boundary_disk_and_hook_match\":true,\"guest_verified\":false,\"presentation_verified\":false";
    if(p.coherent&&p.state_bytes==4)o<<",\"call_entries\":"<<p.counter;
    if(p.metrics){auto& m=*p.metrics;o<<",\"call_entries\":"<<m.entries<<",\"memory_valid\":"<<(m.memory_valid?"true":"false");
        if(m.memory_valid)o<<",\"total_pages\":"<<m.total_pages<<",\"free_pages\":"<<m.free_pages<<",\"minimum_free_pages\":"<<m.minimum_free_pages<<",\"samples\":"<<m.samples;
        if(m.calls_per_second)o<<",\"calls_per_second\":"<<*m.calls_per_second;
        if(m.interval_ms)o<<",\"interval_ms\":"<<*m.interval_ms;
    }
    o<<'}';return o.str();
}
}
