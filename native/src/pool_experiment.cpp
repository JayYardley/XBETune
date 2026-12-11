#include "xbt/pool_experiment.hpp"
#include "xbt/arena.hpp"
#include <algorithm>
#include <fstream>
namespace xbt {
namespace fs=std::filesystem;
namespace {
void require(bool b,const char* msg){if(!b)throw Error(msg);}
bool equal(View a,View b){return a.size()==b.size()&&std::equal(a.begin(),a.end(),b.begin());}
void check(std::stop_token stop){require(!stop.stop_requested(),"Experiment cancelled");}
struct FreshDirectory{
    fs::path path;
    explicit FreshDirectory(const fs::path& p):path(p){
        require(!fs::is_symlink(path)&&fs::create_directory(path),"Choose a fresh experiment directory");
    }
    // A failed write leaves an unsealed directory for diagnosis; never
    // recursively delete caller-controlled paths or overwrite an old run.
};
void write(const fs::path& p,View b){
    require(!fs::exists(p)&&!fs::is_symlink(p),"Artifact already exists");
    std::ofstream f(p,std::ios::binary|std::ios::out);
    require(bool(f)&&bool(f.write(reinterpret_cast<const char*>(b.data()),static_cast<std::streamsize>(b.size()))),"Artifact write failed");
    f.flush();require(bool(f),"Artifact flush failed");f.close();require(bool(f),"Artifact close failed");
}
Bytes read(const fs::path& p,std::size_t cap){
    require(!fs::is_symlink(p)&&fs::is_regular_file(p)&&fs::file_size(p)<=cap,"Missing or oversized artifact");
    auto b=load(p);require(b.size()<=cap,"Artifact changed during read");return b;
}
void directory(const fs::path& p){require(!fs::is_symlink(p)&&fs::is_directory(p),"Invalid artifact directory");}
void seal(const fs::path& p,View payload){
    auto h=sha256(payload);write(p/"complete.sha256",h);
}
void sealed(const fs::path& p,View payload){
    auto h=sha256(payload);require(equal(read(p/"complete.sha256",32),h),"Incomplete or changed artifact");
}
void word(Bytes& b,std::uint32_t n){for(unsigned i=0;i<4;++i)b.push_back(static_cast<std::uint8_t>(n>>(8*i)));}
Sha256 plan_id(const MemorySession& session,const PoolReview& r,const Transaction& tx,std::uint32_t cut){
    Bytes b{'X','B','T','P','O','O','L',1};
    auto add=[&](const Sha256& h){b.insert(b.end(),h.begin(),h.end());};
    auto& e=session.evidence();add(e.scope.source);add(e.scope.hardware_profile);add(e.scope.configuration);
    word(b,static_cast<std::uint32_t>(e.scope.relative_xbe.size()));b.insert(b.end(),e.scope.relative_xbe.begin(),e.scope.relative_xbe.end());
    word(b,r.writer_va);word(b,r.call_va);word(b,r.ordinal);word(b,e.original_bytes);word(b,cut);
    add(tx.candidate);add(sha256(encode_journal(tx)));return sha256(b);
}
Bytes manifest(const PoolExperiment& result){
    Bytes b{'X','B','T','C',1,0,0,0};b.insert(b.end(),result.plan.begin(),result.plan.end());
    b.insert(b.end(),result.transaction.source.begin(),result.transaction.source.end());
    b.insert(b.end(),result.transaction.candidate.begin(),result.transaction.candidate.end());
    word(b,result.cut_bytes);word(b,result.new_capacity);return b;
}
}
PoolExperiment generate_pool_experiment(const Xbe& x,const MemorySession& session,const PoolReview& review,
        const Limits& limits,std::stop_token stop){
    check(stop);auto& e=session.evidence();auto cut=session.next_cut();
    require(cut&&x.hash()==e.scope.source&&review.source==x.hash()&&review.writer_va==e.writer_va&&
        review.ownership_reviewed&&review.consumers_reviewed&&
        (review.ordinal==14||review.ordinal==15),"No reviewed bounded pool experiment");
    require(std::uint64_t(review.writer_va)+5==review.call_va,"Pool push must directly precede call");
    auto a=analyze(x,limits,stop);require(!a.cancelled&&!a.budget_exhausted&&!a.ambiguous,"Incomplete pool analysis");
    auto arenas=discover_arenas(x,a,stop);
    require(!arenas.incomplete&&!arenas.cancelled&&!arenas.truncated,"Incomplete arena check before isolated pool edit");
    for(auto& anchor:arenas.anchors)
        require(std::find(anchor.allocation_calls.begin(),anchor.allocation_calls.end(),review.call_va)==anchor.allocation_calls.end(),
            "Stored root pointer requires linked arena review, not isolated pool edit");
    auto push=a.instruction(review.writer_va),call=a.instruction(review.call_va);
    auto p=x.read(review.writer_va,5),c=x.read(review.call_va,6);
    auto ps=x.section(review.writer_va),cs=x.section(review.call_va);
    require(push&&call&&ps&&ps==cs&&ps->preloaded()&&ps->executable()&&
        a.covers(review.writer_va,11)&&push->size==5&&push->flow==Flow::normal&&push->imm_offset==1&&push->imm_size==4&&
        p&&(*p)[0]==0x68&&u32(*p,1)==e.original_bytes&&
        call->size==6&&call->flow==Flow::call&&c&&(*c)[0]==0xff&&(*c)[1]==0x15,"Exact pool instruction pair differs");
    auto slot=u32(*c,2);
    require(std::any_of(x.imports().begin(),x.imports().end(),[&](auto i){return i.slot==slot&&i.ordinal==review.ordinal;}),"Pool import differs");
    for(std::uint32_t j=0;j<11;++j)
        require(a.incoming(review.writer_va+j).empty(),"Alternate entry or reference into pool pair");
    require(review.writer_va!=x.entry(),"Pool writer is executable entry");
    auto next=e.original_bytes-*cut;
    Bytes before(p->begin(),p->end()),after{0x68};word(after,next);
    Recipe recipe{"reviewed-pool-capacity",review.writer_va,std::move(before),std::move(after),{}, {}, {}};
    auto tx=apply_immediate_experiment(x,x.hash(),std::span(&recipe,1),limits,stop);
    require(equal(restore(tx.image,tx),x.bytes()),"Pool rollback differs");
    auto id=plan_id(session,review,tx,*cut);check(stop);
    return {std::move(tx),id,*cut,next};
}
PoolExperiment verify_pool_experiment(const fs::path& p,const MemorySession& session,const PoolReview& review,
        const Limits& limits,std::stop_token stop){
    directory(p);auto m=read(p/"experiment.xbtc",128);sealed(p,m);
    auto candidate=read(p/"candidate.xbe",max_file),j=read(p/"rollback.xbtj",34u*1024u*1024u);
    Xbe source(restore(candidate,decode_journal(j)));
    auto r=generate_pool_experiment(source,session,review,limits,stop);
    require(equal(candidate,r.transaction.image)&&equal(j,encode_journal(r.transaction))&&equal(m,manifest(r)),
        "Export reconstruction differs");return r;
}
void export_pool_experiment(const fs::path& original,const fs::path& output,const MemorySession& session,const PoolReview& review,
        const Limits& limits,std::stop_token stop){
    Xbe x=Xbe::open(original);auto r=generate_pool_experiment(x,session,review,limits,stop);
    auto j=encode_journal(r.transaction),m=manifest(r);check(stop);FreshDirectory d(output);
    write(d.path/"candidate.xbe",r.transaction.image);write(d.path/"rollback.xbtj",j);write(d.path/"experiment.xbtc",m);
    require(equal(read(d.path/"candidate.xbe",max_file),r.transaction.image)&&equal(read(d.path/"rollback.xbtj",34u*1024u*1024u),j)&&
        equal(read(d.path/"experiment.xbtc",128),m)&&Xbe::open(original).hash()==x.hash(),"Export readback or source differs");
    check(stop);seal(d.path,m);
    (void)verify_pool_experiment(d.path,session,review,limits,stop);
}
void save_memory_checkpoint(const fs::path& p,const MemorySession& s){
    auto b=encode_memory_session(s);FreshDirectory d(p);write(d.path/"session.xbtm",b);
    auto copy=read(d.path/"session.xbtm",128u*1024u);
    require(equal(b,copy)&&equal(b,encode_memory_session(decode_memory_session(copy,s.evidence(),s.baseline(),s.phases()))),"Checkpoint readback differs");
    seal(d.path,b);
}
MemorySession load_memory_checkpoint(const fs::path& p,const CapacityEvidence& e,const Sha256& baseline,std::span<const MemoryPhase> phases){
    directory(p);auto b=read(p/"session.xbtm",128u*1024u);sealed(p,b);
    return decode_memory_session(b,e,baseline,phases);
}
}
