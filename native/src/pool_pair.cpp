#include "xbt/pool_pair.hpp"
#include <algorithm>
#include <fstream>
#include <map>
#include <type_traits>
namespace xbt {
namespace fs=std::filesystem;
namespace {
void require(bool b,const char* msg){if(!b)throw Error(msg);}
bool eq(View a,View b){return a.size()==b.size()&&std::equal(a.begin(),a.end(),b.begin());}
void check(std::stop_token stop){require(!stop.stop_requested(),"Matched pair cancelled");}
Bytes read(const fs::path& p,std::size_t cap){
    require(!fs::is_symlink(p)&&fs::is_regular_file(p)&&fs::file_size(p)<=cap,"Missing or oversized pair artifact");
    auto b=load(p);require(b.size()<=cap,"Pair artifact changed");return b;
}
void write(const fs::path& p,View b){
    require(!fs::exists(p)&&!fs::is_symlink(p),"Pair artifact exists");
    std::ofstream f(p,std::ios::binary|std::ios::out);
    require(bool(f)&&bool(f.write(reinterpret_cast<const char*>(b.data()),static_cast<std::streamsize>(b.size()))),"Pair write failed");
    f.close();require(bool(f),"Pair close failed");
}
void directory(const fs::path& p){require(!fs::is_symlink(p)&&fs::is_directory(p),"Invalid pair directory");}
struct Prepared {
    PoolPair identity;
    Bytes trial_image,trial_journal,trial_receipt,raw_journal;
    std::vector<LiveCodeCheck> baseline_writers,trial_writers;
    DiagnosticRequest trial_request;
};
Bytes manifest(const Prepared& p){
    Bytes b{'X','B','T','P','A','I','R',static_cast<std::uint8_t>(p.identity.limit_writer_va?2:1)};
    for(auto& h:{p.identity.original,p.identity.raw_trial,p.identity.baseline,p.identity.trial,p.identity.plan})
        b.insert(b.end(),h.begin(),h.end());
    for(auto n:{p.identity.cut_bytes,p.identity.writer_va,p.identity.state_va})
        for(unsigned i=0;i<4;++i)b.push_back(static_cast<std::uint8_t>(n>>(8*i)));
    if(p.identity.limit_writer_va)for(unsigned i=0;i<4;++i)b.push_back(static_cast<std::uint8_t>(p.identity.limit_writer_va>>(8*i)));
    return b;
}
template<class Review>
Prepared prepare(const fs::path& baseline_dir,const MemorySession& s,const Review& review,
        const DiagnosticRequest& req,const Limits& limits,std::stop_token stop){
    directory(baseline_dir);check(stop);
    require(req.mode==DiagnosticMode::metrics&&req.original_source==s.evidence().scope.source&&req.reviewed&&req.fx_context_reviewed,
        "Matched pair requires reviewed metrics baseline");
    Xbe base(read(baseline_dir/"default.xbe",32u*1024u*1024u));
    require(base.hash()==s.baseline(),"Session baseline differs");
    auto j=read(baseline_dir/"diagnostic.xbtj",34u*1024u*1024u);
    Xbe storage(restore(base.bytes(),decode_journal(j)));
    auto receipt=read(baseline_dir/"workspace.xbtw",96u*1024u);
    auto decoded=decode_workspace_receipt(storage,receipt);
    Xbe original(restore_workspace(storage,decoded));
    auto rebuilt=install_diagnostic(storage,receipt,req,limits,stop);
    require(eq(rebuilt.transaction.image,base.bytes())&&eq(encode_journal(rebuilt.transaction),j),"Baseline diagnostic reconstruction differs");
    // Derive exact reviewed writers independently, never from a manifest.
    std::uint32_t writer=s.evidence().writer_va,limit_writer=0;
    auto experiment=[&]{
        if constexpr(std::is_same_v<Review,PoolReview>){
            auto r=generate_pool_experiment(original,s,review,limits,stop);
            require(review.writer_va==writer,"Pool writer differs");
            return ArenaCapacityExperiment{std::move(r.transaction),r.plan,r.cut_bytes,r.new_capacity};
        }else{
            auto r=generate_arena_capacity_experiment(original,s,review,limits,stop);
            auto d=discover_arena_dependencies(original,analyze(original,limits,stop),stop);
            require(!d.incomplete,"Arena dependency reconstruction incomplete");
            for(auto& g:d.groups)if(g.size_writer==writer&&g.root_call==review.arena.root_call&&
                g.pointer_slot==review.arena.pointer_slot&&g.cursor_slot==review.arena.cursor_slot&&g.limit_slot==review.arena.limit_slot&&
                g.capacity_bytes==review.arena.capacity_bytes){
                require(!limit_writer,"Ambiguous arena limit writer");limit_writer=g.limit_size_writer;
            }
            require(limit_writer&&limit_writer!=writer,"Missing arena limit writer");return r;
        }
    }();
    Xbe raw(experiment.transaction.image);
    std::vector<LiveCodeCheck> before_checks,after_checks;
    std::vector<std::uint32_t> writers{writer};if(limit_writer)writers.push_back(limit_writer);
    // Reuse exact qualified storage; recompute affected section digests only.
    auto replace_writers=[&](const Xbe& baseline){
        Bytes bytes(baseline.bytes().begin(),baseline.bytes().end());
        std::map<std::size_t,const Section*> sections;
        for(auto site:writers){
            auto before=original.read(site,5),after=raw.read(site,5),old=baseline.read(site,5);
            auto off=baseline.offset(site,5);auto sec=baseline.section(site);
            require(before&&after&&old&&off&&sec&&eq(*before,*old),"Capacity writer overlaps diagnostics or differs");
            std::copy(after->begin(),after->end(),bytes.begin()+static_cast<std::ptrdiff_t>(*off));
            sections.emplace(sec->header,sec);
        }
        for(auto [header,sec]:sections){
            auto digest=section_digest(slice(bytes,sec->raw,sec->rawsize));
            std::copy(digest.begin(),digest.end(),bytes.begin()+static_cast<std::ptrdiff_t>(header+36));
        }
        return bytes;
    };
    for(auto site:writers){
        auto before=original.read(site,5),after=raw.read(site,5);
        require(before&&after,"Missing reviewed capacity writer");
        before_checks.push_back({site,Bytes(before->begin(),before->end())});
        after_checks.push_back({site,Bytes(after->begin(),after->end())});
    }
    Xbe ts(replace_writers(storage));
    std::vector<Component> parts;for(auto& c:decoded.components)parts.push_back(c.placement.part);
    auto plan=plan_workspace(parts,decoded.code_bytes+decoded.data_bytes);
    auto tr=qualify_workspace(raw,ts,plan,stop);
    auto tr_bytes=encode_workspace_receipt(tr);
    auto trial_request=req;trial_request.original_source=raw.hash();
    auto t=install_diagnostic(ts,tr_bytes,trial_request,limits,stop);
    require(t.state_va==rebuilt.state_va&&t.wrapper_va==rebuilt.wrapper_va&&
        t.payload_entry==rebuilt.payload_entry&&t.state_bytes==metrics_state_bytes&&
        t.calls==rebuilt.calls&&t.original_target==rebuilt.original_target,"Diagnostic overhead or placement differs");
    Xbe final(t.transaction.image);
    // Exact differential invariant includes all workspace code/data and
    // every original byte except the reviewed scalar edits and digests.
    require(eq(replace_writers(base),final.bytes()),"Pair contains differences outside reviewed capacity edits");
    auto raw_journal=encode_journal(experiment.transaction),tj=encode_journal(t.transaction);
    Bytes identity{'X','B','T','M','A','T','C','H',1};
    for(auto& hash:{experiment.plan,base.hash(),final.hash(),req.expected_record_hash,sha256(tr_bytes),sha256(tj)})
        identity.insert(identity.end(),hash.begin(),hash.end());
    auto pair_id=sha256(identity);check(stop);
    return {{original.hash(),raw.hash(),base.hash(),final.hash(),pair_id,experiment.cut_bytes,writer,t.state_va,limit_writer},
        std::move(t.transaction.image),std::move(tj),std::move(tr_bytes),std::move(raw_journal),
        std::move(before_checks),std::move(after_checks),std::move(trial_request)};
}
void verify_files(const fs::path& dir,const Prepared& p){
    directory(dir);
    auto m=manifest(p);auto hash=sha256(m);
    require(eq(read(dir/"complete.sha256",32),hash)&&eq(read(dir/"pair.xbtp",256),m)&&
        eq(read(dir/"default.xbe",32u*1024u*1024u),p.trial_image)&&
        eq(read(dir/"diagnostic.xbtj",34u*1024u*1024u),p.trial_journal)&&
        eq(read(dir/"workspace.xbtw",96u*1024u),p.trial_receipt)&&
        eq(read(dir/(p.identity.limit_writer_va?"raw-arena.xbtj":"raw-pool.xbtj"),34u*1024u*1024u),p.raw_journal),"Matched pair artifacts differ");
}
}
namespace {
template<class Review>
PoolPair export_pair(const fs::path& base,const fs::path& trial,const MemorySession& s,
    const Review& review,const DiagnosticRequest& req,const Limits& limits,std::stop_token stop){
    auto p=prepare(base,s,review,req,limits,stop);
    require(!fs::is_symlink(trial)&&fs::create_directory(trial),"Choose a fresh pair directory");
    write(trial/"default.xbe",p.trial_image);write(trial/"diagnostic.xbtj",p.trial_journal);
    write(trial/"workspace.xbtw",p.trial_receipt);write(trial/(p.identity.limit_writer_va?"raw-arena.xbtj":"raw-pool.xbtj"),p.raw_journal);
    auto m=manifest(p);write(trial/"pair.xbtp",m);check(stop);
    // Check all data before publishing the completion marker.
    require(eq(read(trial/"default.xbe",32u*1024u*1024u),p.trial_image)&&
        eq(read(trial/"diagnostic.xbtj",34u*1024u*1024u),p.trial_journal)&&
        eq(read(trial/"workspace.xbtw",96u*1024u),p.trial_receipt)&&
        eq(read(trial/(p.identity.limit_writer_va?"raw-arena.xbtj":"raw-pool.xbtj"),34u*1024u*1024u),p.raw_journal)&&
        eq(read(trial/"pair.xbtp",256),m),"Pair readback differs");
    check(stop);write(trial/"complete.sha256",sha256(m));verify_files(trial,p);
    return p.identity;
}
template<class Review>
PoolPair verify_pair(const fs::path& base,const fs::path& trial,const MemorySession& s,
    const Review& review,const DiagnosticRequest& req,const Limits& limits,std::stop_token stop){
    auto p=prepare(base,s,review,req,limits,stop);verify_files(trial,p);check(stop);return p.identity;
}
template<class Review>
PoolPair begin_pair(MemorySession& s,const fs::path& base,const fs::path& trial,
    const Review& review,const DiagnosticRequest& req,const Limits& limits,std::stop_token stop){
    auto p=verify_pair(base,trial,s,review,req,limits,stop);
    s.begin(p.cut_bytes,p.plan,p.trial);return p;
}
template<class Review>
PairedCapture capture_pair(Monitor& monitor,bool trial,const fs::path& base,const fs::path& candidate,
    const MemorySession& s,const Review& review,const DiagnosticRequest& req,std::string_view path,
    const Sha256& run_id,MemoryPhase phase,bool complete,bool fresh,const Limits& limits,std::stop_token stop){
    require(std::any_of(run_id.begin(),run_id.end(),[](auto n){return n!=0;})&&
        std::find(s.phases().begin(),s.phases().end(),phase)!=s.phases().end(),"Unknown run or phase");
    auto p=prepare(base,s,review,req,limits,stop);verify_files(candidate,p);
    auto& writers=trial?p.trial_writers:p.baseline_writers;
    auto proof=capture_diagnostic(monitor,trial?candidate:base,trial?p.trial_request:req,path,limits,stop,writers);
    require(proof.source==(trial?p.identity.raw_trial:p.identity.original)&&
        proof.candidate==(trial?p.identity.trial:p.identity.baseline)&&proof.state_va==p.identity.state_va,
        "Captured matched pair identity differs");
    MemoryRun observation;observation.scope=s.evidence().scope;observation.candidate=proof.candidate;
    observation.run_id=run_id;observation.phase=phase;observation.capture=proof;
    observation.capture.source=p.identity.original; // verified lineage, raw proof returned separately
    observation.local_phase_complete=complete;observation.fresh_counters=fresh;
    return {proof,std::move(observation),p.identity.plan};
}
}

PoolPair export_pool_pair(const fs::path& base,const fs::path& trial,const MemorySession& s,
    const PoolReview& review,const DiagnosticRequest& req,const Limits& limits,std::stop_token stop){
    return export_pair(base,trial,s,review,req,limits,stop);
}
PoolPair verify_pool_pair(const fs::path& base,const fs::path& trial,const MemorySession& s,
    const PoolReview& review,const DiagnosticRequest& req,const Limits& limits,std::stop_token stop){
    return verify_pair(base,trial,s,review,req,limits,stop);
}
PoolPair begin_pool_pair(MemorySession& s,const fs::path& base,const fs::path& trial,
    const PoolReview& review,const DiagnosticRequest& req,const Limits& limits,std::stop_token stop){
    return begin_pair(s,base,trial,review,req,limits,stop);
}
PairedCapture capture_pool_pair(Monitor& monitor,bool trial,const fs::path& base,const fs::path& candidate,
    const MemorySession& s,const PoolReview& review,const DiagnosticRequest& req,std::string_view path,
    const Sha256& run_id,MemoryPhase phase,bool complete,bool fresh,const Limits& limits,std::stop_token stop){
    return capture_pair(monitor,trial,base,candidate,s,review,req,path,run_id,phase,complete,fresh,limits,stop);
}

PoolPair export_arena_pair(const fs::path& base,const fs::path& trial,const MemorySession& s,
    const ArenaDependencyReview& review,const DiagnosticRequest& req,const Limits& limits,std::stop_token stop){
    return export_pair(base,trial,s,review,req,limits,stop);
}
PoolPair verify_arena_pair(const fs::path& base,const fs::path& trial,const MemorySession& s,
    const ArenaDependencyReview& review,const DiagnosticRequest& req,const Limits& limits,std::stop_token stop){
    return verify_pair(base,trial,s,review,req,limits,stop);
}
PoolPair begin_arena_pair(MemorySession& s,const fs::path& base,const fs::path& trial,
    const ArenaDependencyReview& review,const DiagnosticRequest& req,const Limits& limits,std::stop_token stop){
    return begin_pair(s,base,trial,review,req,limits,stop);
}
PairedCapture capture_arena_pair(Monitor& monitor,bool trial,const fs::path& base,const fs::path& candidate,
    const MemorySession& s,const ArenaDependencyReview& review,const DiagnosticRequest& req,std::string_view path,
    const Sha256& run_id,MemoryPhase phase,bool complete,bool fresh,const Limits& limits,std::stop_token stop){
    return capture_pair(monitor,trial,base,candidate,s,review,req,path,run_id,phase,complete,fresh,limits,stop);
}
}
