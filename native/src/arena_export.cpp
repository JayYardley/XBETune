#include "xbt/arena_export.hpp"
#include <algorithm>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
namespace xbt {
namespace fs=std::filesystem;
namespace {
void require(bool b,const char* why){if(!b)throw Error(why);}
bool eq(View a,View b){return a.size()==b.size()&&std::equal(a.begin(),a.end(),b.begin());}
bool nonzero(const Sha256& h){return std::any_of(h.begin(),h.end(),[](auto n){return n!=0;});}
void check(std::stop_token s){require(!s.stop_requested(),"Arena export cancelled");}
void word(Bytes& b,std::uint32_t n){for(unsigned i=0;i<4;++i)b.push_back(static_cast<std::uint8_t>(n>>(8*i)));}
bool phase_ok(MemoryPhase p){return p==MemoryPhase::menu||p==MemoryPhase::gameplay||p==MemoryPhase::transition||p==MemoryPhase::movie;}
constexpr std::size_t image_cap=32u*1024u*1024u,journal_cap=34u*1024u*1024u,receipt_cap=96u*1024u,manifest_cap=4096;
Bytes read(const fs::path& p,std::size_t cap){
    require(!fs::is_symlink(p)&&fs::is_regular_file(p)&&fs::file_size(p)<=cap,"Missing or oversized arena artifact");
    auto b=load(p);require(b.size()<=cap,"Arena artifact changed");return b;
}
void write(const fs::path& p,View b){
    require(!fs::exists(p)&&!fs::is_symlink(p),"Arena artifact exists");
    std::ofstream f(p,std::ios::binary|std::ios::out);
    require(bool(f)&&bool(f.write(reinterpret_cast<const char*>(b.data()),static_cast<std::streamsize>(b.size()))),"Arena artifact write failed");
    f.close();require(bool(f),"Arena artifact close failed");
}
void scope_gate(const MemoryScope& s){
    require(nonzero(s.source)&&nonzero(s.hardware_profile)&&nonzero(s.configuration)&&
        !s.relative_xbe.empty()&&s.relative_xbe.size()<=1024&&s.relative_xbe.ends_with(".xbe"),"Invalid arena scope");
    std::size_t start=0;
    while(start<s.relative_xbe.size()){
        auto end=s.relative_xbe.find('/',start);if(end==std::string::npos)end=s.relative_xbe.size();
        auto part=s.relative_xbe.substr(start,end-start);require(!part.empty()&&part!="."&&part!="..","Invalid arena relative path");
        for(unsigned char c:part)require(c>=32&&c!=127&&c!=92&&c!=':'&&!(c>='A'&&c<='Z'),"Noncanonical arena path");
        start=end+1;
    }
}
Bytes manifest(const ArenaHighwaterInstall& r,const ArenaHighwaterRequest& req,View receipt,View journal){
    auto& v=req.review;scope_gate(v.scope);
    Bytes b{'X','B','T','A','R','E','N',static_cast<std::uint8_t>(req.mailbox?2:1)};
    for(auto& h:{r.original,r.transaction.source,r.transaction.candidate,v.scope.hardware_profile,v.scope.configuration,req.payload_hash,sha256(receipt),sha256(journal)})
        b.insert(b.end(),h.begin(),h.end());
    word(b,static_cast<std::uint32_t>(v.scope.relative_xbe.size()));b.insert(b.end(),v.scope.relative_xbe.begin(),v.scope.relative_xbe.end());
    for(auto n:{v.root_call,v.pointer_slot,v.cursor_slot,v.limit_slot,v.capacity_bytes,r.state_va,r.payload_entry,
        static_cast<std::uint32_t>(r.stores.size()),static_cast<std::uint32_t>(r.unclassified_cursor_references)})word(b,n);
    for(auto site:r.stores)word(b,site);
    if(req.mailbox)word(b,r.mailbox_va);
    return b;
}
ArenaExport identity(const ArenaHighwaterInstall& r,View m){
    return {r.original,r.transaction.candidate,sha256(m),r.state_va,r.stores.size(),r.unclassified_cursor_references,r.mailbox_va};
}
struct Rebuilt{ArenaHighwaterInstall install;ArenaExport id;};
Rebuilt rebuild(const fs::path& dir,const ArenaHighwaterRequest& req,const Limits& limits,std::stop_token stop){
    check(stop);scope_gate(req.review.scope);
    require(!fs::is_symlink(dir)&&fs::is_directory(dir),"Invalid arena directory");
    auto m=read(dir/"arena.xbta",manifest_cap);
    require(eq(read(dir/"complete.sha256",32),sha256(m)),"Incomplete arena export");
    auto candidate=read(dir/"default.xbe",image_cap),j=read(dir/"arena.xbtj",journal_cap),receipt=read(dir/"workspace.xbtw",receipt_cap);
    Xbe storage(restore(candidate,decode_journal(j)));
    auto r=install_arena_highwater(storage,receipt,req,limits,stop);
    require(eq(r.transaction.image,candidate)&&eq(encode_journal(r.transaction),j)&&eq(manifest(r,req,receipt,j),m),"Arena reconstruction differs");
    auto id=identity(r,m);return {std::move(r),id};
}
std::string folded(std::string s){for(auto& c:s)if(c>='A'&&c<='Z')c=static_cast<char>(c+32);return s;}
bool same(const ArenaExport& a,const ArenaExport& b){
    return a.source==b.source&&a.candidate==b.candidate&&a.experiment==b.experiment&&a.state_va==b.state_va&&
        a.store_count==b.store_count&&a.unclassified_cursor_references==b.unclassified_cursor_references&&a.mailbox_va==b.mailbox_va;
}
bool peak_ok(const ArenaPeak& p,std::uint32_t cap){
    return p.coherent&&p.usable&&!p.faults&&p.updates&&p.capacity_bytes==cap&&p.last_bytes<=p.peak_bytes&&p.peak_bytes<=cap;
}
}
ArenaExport export_arena_highwater(const fs::path& source,const fs::path& dir,const ArenaHighwaterRequest& req,
        const AllocationRunner& runner,const Limits& limits,std::stop_token stop){
    check(stop);scope_gate(req.review.scope);Xbe original=Xbe::open(source);
    require(original.hash()==req.review.scope.source&&original.bytes().size()<=image_cap,"Arena source differs or exceeds budget");
    require(!fs::exists(dir)&&!fs::is_symlink(dir),"Choose fresh arena directory");
    auto allocation=allocate_workspace(original,arena_highwater_components(req),runner,32768,stop);
    auto receipt=encode_workspace_receipt(allocation.receipt);
    auto r=install_arena_highwater(Xbe(std::move(allocation.image)),receipt,req,limits,stop);
    auto j=encode_journal(r.transaction),m=manifest(r,req,receipt,j);
    require(r.transaction.image.size()<=image_cap&&j.size()<=journal_cap&&receipt.size()<=receipt_cap&&m.size()<=manifest_cap,"Arena export exceeds budget");
    check(stop);require(fs::create_directory(dir),"Choose fresh arena directory");
    write(dir/"default.xbe",r.transaction.image);write(dir/"arena.xbtj",j);write(dir/"workspace.xbtw",receipt);write(dir/"arena.xbta",m);
    require(eq(read(dir/"default.xbe",image_cap),r.transaction.image)&&eq(read(dir/"arena.xbtj",journal_cap),j)&&
        eq(read(dir/"workspace.xbtw",receipt_cap),receipt)&&eq(read(dir/"arena.xbta",manifest_cap),m)&&Xbe::open(source).hash()==original.hash(),
        "Arena export readback differs");
    check(stop);write(dir/"complete.sha256",sha256(m));return rebuild(dir,req,limits,stop).id;
}
ArenaExport verify_arena_highwater(const fs::path& dir,const ArenaHighwaterRequest& req,const Limits& limits,std::stop_token stop){
    return rebuild(dir,req,limits,stop).id;
}
ArenaCapture capture_arena_highwater(Monitor& monitor,const fs::path& dir,const ArenaHighwaterRequest& req,
        std::string_view path,const Limits& limits,std::stop_token stop){
    require(!req.mailbox,"Mailbox mode requires retail report delivery, not legacy capture");
    auto r=rebuild(dir,req,limits,stop);Xbe candidate(r.install.transaction.image);
    auto expected=folded(console_path(path));auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(120);
    auto budget=[&]{check(stop);require(std::chrono::steady_clock::now()<deadline,"Arena capture deadline exceeded");};
    auto running=monitor.running_image();require(folded(running)==expected,"Running arena title differs");
    auto regions=monitor.regions();
    auto title=[&]{budget();require(folded(monitor.running_image())==expected,"Running arena title changed");};
    auto memory=[&](std::uint32_t va,std::size_t n){
        Bytes b;for(std::size_t i=0;i<n;i+=64){budget();auto v=monitor.memory(va+static_cast<std::uint32_t>(i),std::min<std::size_t>(64,n-i),regions);b.insert(b.end(),v.begin(),v.end());}return b;
    };
    auto signatures=[&]{
        title();for(auto& c:r.install.transaction.journal){
            if(c.offset<candidate.headers())continue;
            auto va=candidate.address(c.offset,c.after.size());
            require(va&&candidate.section(*va)&&candidate.section(*va)->executable()&&eq(memory(*va,c.after.size()),c.after),"Live arena code differs");
        }title();
    };
    budget();require(monitor.running_hash(running,candidate.bytes().size())==candidate.hash(),"Arena backing identity differs");
    signatures();auto a=memory(r.id.state_va,arena_highwater_bytes),b=memory(r.id.state_va,arena_highwater_bytes);signatures();
    budget();require(monitor.running_hash(running,candidate.bytes().size())==candidate.hash(),"Arena backing identity changed");signatures();
    return {r.id,decode_arena_peak(a,b,req.review.capacity_bytes)};
}
std::string arena_capture_json(const ArenaCapture& c){
    std::ostringstream o;o<<"{\"schema\":\"xbetune-native-arena-capture-v1\",\"source_sha256\":\""<<hex(c.identity.source)
        <<"\",\"candidate_sha256\":\""<<hex(c.identity.candidate)<<"\",\"experiment_sha256\":\""<<hex(c.identity.experiment)
        <<"\",\"store_count\":"<<c.identity.store_count<<",\"unclassified_cursor_references\":"<<c.identity.unclassified_cursor_references
        <<",\"peak\":"<<arena_peak_json(c.peak)<<",\"guest_verified\":false}";return o.str();
}
ArenaQualification qualify_arena_runs(const fs::path& dir,const ArenaHighwaterRequest& req,std::span<const ArenaRun> runs,
        std::span<const MemoryPhase> required,const Limits& limits,std::stop_token stop){
    auto fail=[](const char* msg){ArenaQualification q;q.reason=msg;return q;};
    if(runs.empty()||runs.size()>128||required.empty()||required.size()>4)return fail("Invalid arena run bounds");
    auto id=verify_arena_highwater(dir,req,limits,stop);
    if(id.unclassified_cursor_references)return fail("Unclassified cursor references block trial research");
    std::set<MemoryPhase> phases;for(auto p:required)if(!phase_ok(p)||!phases.insert(p).second)return fail("Invalid arena phase");
    if(!phases.contains(MemoryPhase::menu)||!phases.contains(MemoryPhase::gameplay)||!phases.contains(MemoryPhase::transition))return fail("Core phases required");
    std::map<MemoryPhase,unsigned> counts;std::set<Sha256> seen;ArenaQualification q;
    for(auto& r:runs){
        if(stop.stop_requested())return fail("Arena qualification cancelled");
        if(r.scope!=req.review.scope||!nonzero(r.run_id)||!seen.insert(r.run_id).second||
            !phases.contains(r.phase)||!r.locally_fresh||!r.phase_complete||
            !same(r.first.identity,id)||!same(r.last.identity,id)||
            !peak_ok(r.first.peak,req.review.capacity_bytes)||!peak_ok(r.last.peak,req.review.capacity_bytes)||
            !arena_peak_progress(r.first.peak,r.last.peak)||r.last.peak.updates<=r.first.peak.updates)
            return fail("Unmatched, stale or incomplete arena run");
        ++counts[r.phase];q.observed_peak_bytes=std::max(q.observed_peak_bytes,r.last.peak.peak_bytes);
    }
    for(auto p:required){if(counts[p]<2)return fail("Two independent local runs per phase required");++q.matched_phases;}
    if(!q.observed_peak_bytes||q.observed_peak_bytes>=req.review.capacity_bytes)return fail("No observed capacity headroom");
    q.ready=true;q.reason="Repeated observed peaks support further review only; semantic writer closure and capacity consumers unproven";return q;
}
std::string arena_qualification_json(const ArenaQualification& q){
    std::ostringstream o;o<<"{\"schema\":\"xbetune-native-arena-qualification-v1\",\"ready_for_review\":"<<(q.ready?"true":"false")
        <<",\"reason\":"<<json_string(q.reason)<<",\"all_writers_verified\":false,\"capacity_evidence_authorized\":false,\"patch_authorized\":false";
    if(q.ready)o<<",\"observed_peak_bytes\":"<<q.observed_peak_bytes<<",\"matched_phases\":"<<q.matched_phases;
    o<<'}';return o.str();
}
}
