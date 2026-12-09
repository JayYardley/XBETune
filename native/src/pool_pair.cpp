#include "xbt/pool_pair.hpp"
#include <algorithm>
#include <fstream>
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
    Bytes baseline_writer,trial_writer;
    DiagnosticRequest trial_request;
};
Bytes manifest(const Prepared& p){
    Bytes b{'X','B','T','P','A','I','R',1};
    for(auto& h:{p.identity.original,p.identity.raw_trial,p.identity.baseline,p.identity.trial,p.identity.plan})
        b.insert(b.end(),h.begin(),h.end());
    for(auto n:{p.identity.cut_bytes,p.identity.writer_va,p.identity.state_va})
        for(unsigned i=0;i<4;++i)b.push_back(static_cast<std::uint8_t>(n>>(8*i)));
    return b;
}
Prepared prepare(const fs::path& baseline_dir,const MemorySession& s,const PoolReview& review,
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
    auto pool=generate_pool_experiment(original,s,review,limits,stop);
    Xbe raw(pool.transaction.image);
    auto writer=review.writer_va;
    auto before=original.read(writer,5),after=raw.read(writer,5),baseline_code=base.read(writer,5);
    require(before&&after&&baseline_code&&eq(*before,*baseline_code),"Baseline writer overlaps diagnostic");
    // Reuse the already qualified storage, changing only the exact reviewed
    // writer and the active section digest. Requalify against raw trial.
    auto off=storage.offset(writer,5);auto sec=storage.section(writer);
    require(off&&sec&&eq(*before,*storage.read(writer,5)),"Workspace writer differs");
    Bytes trial_storage(storage.bytes().begin(),storage.bytes().end());
    std::copy(after->begin(),after->end(),trial_storage.begin()+static_cast<std::ptrdiff_t>(*off));
    auto digest=section_digest(slice(trial_storage,sec->raw,sec->rawsize));
    std::copy(digest.begin(),digest.end(),trial_storage.begin()+static_cast<std::ptrdiff_t>(sec->header+36));
    Xbe ts(std::move(trial_storage));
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
    auto fsec=final.section(writer),bsec=base.section(writer);
    require(fsec&&bsec&&fsec->header==bsec->header&&final.offset(writer,5)==base.offset(writer,5)&&
        final.bytes().size()==base.bytes().size()&&eq(*after,*final.read(writer,5)),"Matched writer differs");
    // Strong differential invariant: outside the selected instruction and
    // its active section digest, every byte must match, including workspace.
    Bytes expected(base.bytes().begin(),base.bytes().end());
    auto foff=*final.offset(writer,5);
    std::copy(after->begin(),after->end(),expected.begin()+static_cast<std::ptrdiff_t>(foff));
    auto fd=section_digest(slice(expected,fsec->raw,fsec->rawsize));
    std::copy(fd.begin(),fd.end(),expected.begin()+static_cast<std::ptrdiff_t>(fsec->header+36));
    require(eq(expected,final.bytes()),"Pair contains differences outside the reviewed capacity edit");
    auto raw_journal=encode_journal(pool.transaction),tj=encode_journal(t.transaction);
    Bytes identity{'X','B','T','M','A','T','C','H',1};
    for(auto& hash:{pool.plan,base.hash(),final.hash(),req.expected_record_hash,sha256(tr_bytes),sha256(tj)})
        identity.insert(identity.end(),hash.begin(),hash.end());
    auto pair_id=sha256(identity);check(stop);
    return {{original.hash(),raw.hash(),base.hash(),final.hash(),pair_id,pool.cut_bytes,writer,t.state_va},
        std::move(t.transaction.image),std::move(tj),std::move(tr_bytes),std::move(raw_journal),
        Bytes(before->begin(),before->end()),Bytes(after->begin(),after->end()),std::move(trial_request)};
}
void verify_files(const fs::path& dir,const Prepared& p){
    directory(dir);
    auto m=manifest(p);auto hash=sha256(m);
    require(eq(read(dir/"complete.sha256",32),hash)&&eq(read(dir/"pair.xbtp",256),m)&&
        eq(read(dir/"default.xbe",32u*1024u*1024u),p.trial_image)&&
        eq(read(dir/"diagnostic.xbtj",34u*1024u*1024u),p.trial_journal)&&
        eq(read(dir/"workspace.xbtw",96u*1024u),p.trial_receipt)&&
        eq(read(dir/"raw-pool.xbtj",34u*1024u*1024u),p.raw_journal),"Matched pair artifacts differ");
}
}
PoolPair export_pool_pair(const fs::path& base,const fs::path& trial,const MemorySession& s,
    const PoolReview& review,const DiagnosticRequest& req,const Limits& limits,std::stop_token stop){
    auto p=prepare(base,s,review,req,limits,stop);
    require(!fs::is_symlink(trial)&&fs::create_directory(trial),"Choose a fresh pair directory");
    write(trial/"default.xbe",p.trial_image);write(trial/"diagnostic.xbtj",p.trial_journal);
    write(trial/"workspace.xbtw",p.trial_receipt);write(trial/"raw-pool.xbtj",p.raw_journal);
    auto m=manifest(p);write(trial/"pair.xbtp",m);check(stop);
    // Check all data before publishing the completion marker.
    require(eq(read(trial/"default.xbe",32u*1024u*1024u),p.trial_image)&&
        eq(read(trial/"diagnostic.xbtj",34u*1024u*1024u),p.trial_journal)&&
        eq(read(trial/"workspace.xbtw",96u*1024u),p.trial_receipt)&&
        eq(read(trial/"raw-pool.xbtj",34u*1024u*1024u),p.raw_journal)&&
        eq(read(trial/"pair.xbtp",256),m),"Pair readback differs");
    check(stop);write(trial/"complete.sha256",sha256(m));verify_files(trial,p);
    return p.identity;
}
PoolPair verify_pool_pair(const fs::path& base,const fs::path& trial,const MemorySession& s,
    const PoolReview& review,const DiagnosticRequest& req,const Limits& limits,std::stop_token stop){
    auto p=prepare(base,s,review,req,limits,stop);verify_files(trial,p);check(stop);return p.identity;
}
PoolPair begin_pool_pair(MemorySession& s,const fs::path& base,const fs::path& trial,
    const PoolReview& review,const DiagnosticRequest& req,const Limits& limits,std::stop_token stop){
    auto p=verify_pool_pair(base,trial,s,review,req,limits,stop);
    s.begin(p.cut_bytes,p.plan,p.trial);return p;
}
PairedCapture capture_pool_pair(Monitor& monitor,bool trial,const fs::path& base,const fs::path& candidate,
    const MemorySession& s,const PoolReview& review,const DiagnosticRequest& req,std::string_view path,
    const Sha256& run_id,MemoryPhase phase,bool complete,bool fresh,const Limits& limits,std::stop_token stop){
    require(std::any_of(run_id.begin(),run_id.end(),[](auto n){return n!=0;})&&
        std::find(s.phases().begin(),s.phases().end(),phase)!=s.phases().end(),"Unknown run or phase");
    auto p=prepare(base,s,review,req,limits,stop);verify_files(candidate,p);
    LiveCodeCheck writer{p.identity.writer_va,trial?p.trial_writer:p.baseline_writer};
    auto proof=capture_diagnostic(monitor,trial?candidate:base,trial?p.trial_request:req,path,limits,stop,std::span(&writer,1));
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
