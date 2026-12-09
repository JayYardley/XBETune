#include "xbt/memory_session.hpp"
#include <algorithm>
#include <set>
#include <sstream>
namespace xbt {
namespace {
void require(bool b,const char* msg){if(!b)throw Error(msg);}
bool nz(const Sha256& h){return std::any_of(h.begin(),h.end(),[](auto n){return n!=0;});}
bool phase_ok(MemoryPhase p){return p==MemoryPhase::menu||p==MemoryPhase::gameplay||p==MemoryPhase::transition||p==MemoryPhase::movie;}
constexpr std::size_t cap=128*1024, max_runs=64;
struct Writer{
    Bytes b;
    void word(std::uint32_t n){for(unsigned i=0;i<4;++i)b.push_back(static_cast<std::uint8_t>(n>>(8*i)));}
    void digest(const Sha256& h){b.insert(b.end(),h.begin(),h.end());}
    void str(const std::string& s){word(static_cast<std::uint32_t>(s.size()));b.insert(b.end(),s.begin(),s.end());}
};
struct Reader{
    View b;std::size_t pos=0;
    std::uint32_t word(){auto n=u32(b,pos);pos+=4;return n;}
    Sha256 digest(){auto v=slice(b,pos,32);pos+=32;Sha256 h{};std::copy(v.begin(),v.end(),h.begin());return h;}
    bool flag(){auto n=word();require(n<=1,"Invalid checkpoint flag");return n!=0;}
};
void identity(Writer& w,const CapacityEvidence& e,const Sha256& b,std::span<const MemoryPhase> phases){
    w.digest(e.scope.source);w.digest(e.scope.hardware_profile);w.digest(e.scope.configuration);
    w.str(e.scope.relative_xbe);w.digest(b);w.word(e.writer_va);w.word(e.original_bytes);
    w.word(e.observed_peak_bytes);w.word(e.reserve_bytes);w.word(e.all_writers_observed);
    w.word(e.complete_phase_coverage);w.word(e.exact_capacity_consumer);
    w.word(static_cast<std::uint32_t>(phases.size()));for(auto p:phases)w.word(static_cast<std::uint32_t>(p));
}
void run_write(Writer& w,const MemoryRun& r){
    w.digest(r.run_id);w.digest(r.candidate);w.word(static_cast<std::uint32_t>(r.phase));
    w.word(r.local_phase_complete);w.word(r.fresh_counters);
    auto& c=r.capture;w.digest(c.source);w.digest(c.candidate);w.word(c.state_va);w.word(c.state_bytes);
    w.word(c.counter);w.word(c.coherent);w.word(c.metrics.has_value());
    if(c.metrics){auto& m=*c.metrics;w.word(m.entries);w.word(m.updates);w.word(m.samples);w.word(m.total_pages);
        w.word(m.free_pages);w.word(m.minimum_free_pages);w.word(m.initialized);w.word(m.memory_valid);
        for(auto n:{m.calls_per_second,m.interval_ms}){w.word(n.has_value());if(n)w.word(*n);}}
}
MemoryRun run_read(Reader& r,const MemoryScope& scope){
    MemoryRun v;v.scope=scope;v.run_id=r.digest();v.candidate=r.digest();v.phase=static_cast<MemoryPhase>(r.word());
    v.local_phase_complete=r.flag();v.fresh_counters=r.flag();auto& c=v.capture;c.source=r.digest();c.candidate=r.digest();
    c.state_va=r.word();c.state_bytes=r.word();c.counter=r.word();c.coherent=r.flag();
    if(r.flag()){MetricsSnapshot m;m.entries=r.word();m.updates=r.word();m.samples=r.word();m.total_pages=r.word();
        m.free_pages=r.word();m.minimum_free_pages=r.word();m.initialized=r.flag();m.memory_valid=r.flag();
        if(r.flag())m.calls_per_second=r.word();
        if(r.flag())m.interval_ms=r.word();
        c.metrics=m;}
    return v;
}
}
MemorySession::MemorySession(CapacityEvidence e,Sha256 b,std::vector<MemoryPhase> p)
    :evidence_(std::move(e)),baseline_(b),phases_(std::move(p)){
    require(nz(baseline_)&&plan_capacity(evidence_,{}).evidence_complete,"Incomplete experiment identity or capacity evidence");
    require(!phases_.empty()&&phases_.size()<=4,"Invalid experiment phase count");
    std::set<MemoryPhase> unique;
    for(auto phase:phases_)require(phase_ok(phase)&&unique.insert(phase).second,"Invalid experiment phase");
    require(unique.contains(MemoryPhase::menu)&&unique.contains(MemoryPhase::gameplay)&&unique.contains(MemoryPhase::transition),
        "Menu, gameplay and transition coverage required");
}
CapacityPlan MemorySession::plan()const{
    std::vector<CapacityTrial> rows;for(auto& r:records_)rows.push_back(r.trial);
    return plan_capacity(evidence_,rows);
}
std::optional<std::uint32_t> MemorySession::next_cut()const{
    auto p=plan();if(p.cuts.empty())return {};return p.cuts.front();
}
void MemorySession::begin(std::uint32_t cut,const Sha256& plan_id,const Sha256& candidate){
    require(records_.size()<8&&next_cut()==cut&&nz(plan_id)&&nz(candidate)&&candidate!=baseline_&&
        candidate!=evidence_.scope.source,"Candidate does not match next bounded experiment");
    for(auto& r:records_)require(r.trial.plan!=plan_id&&r.candidate!=candidate,"Repeated experiment identity");
    records_.push_back({{evidence_.scope,evidence_.writer_va,evidence_.original_bytes,cut,TrialOutcome::pending,plan_id},candidate,{},false});
}
ExperimentRecord& MemorySession::pending(const Sha256& candidate){
    require(!records_.empty()&&records_.back().trial.outcome==TrialOutcome::pending&&records_.back().candidate==candidate,
        "No matching pending experiment");
    return records_.back();
}
TrialOutcome MemorySession::complete(const Sha256& candidate,std::vector<MemoryRun> runs,bool compatible){
    auto& rec=pending(candidate);
    require(!runs.empty()&&runs.size()<=max_runs,"Invalid run count");
    std::set<Sha256> used;
    for(auto& r:records_){for(auto& v:r.runs)used.insert(v.run_id);for(auto& id:r.offline_run_ids)used.insert(id);}
    for(auto& v:runs)require(v.scope==evidence_.scope&&nz(v.run_id)&&used.insert(v.run_id).second&&
        (v.candidate==baseline_||v.candidate==candidate)&&phase_ok(v.phase),"Unmatched or repeated local run");
    auto result=compare_memory(evidence_.scope,baseline_,candidate,runs,phases_);
    rec.runs=std::move(runs);rec.local_compatibility=compatible;
    rec.trial.outcome=result.comparable&&compatible&&result.conservative_gain_bytes>0?
        TrialOutcome::works:TrialOutcome::inconclusive;
    return rec.trial.outcome;
}
void MemorySession::fail(const Sha256& candidate,bool hard){
    auto& rec=pending(candidate);rec.trial.outcome=hard?TrialOutcome::failed:TrialOutcome::inconclusive;
}
Bytes encode_memory_session(const MemorySession& s){
    for(auto& r:s.records())require(!r.offline_sampled,"Offline campaign requires independent archive replay, not legacy checkpoint");
    Writer w;w.b={'X','B','T','M',1,0,0,0};
    identity(w,s.evidence(),s.baseline(),s.phases());
    w.word(static_cast<std::uint32_t>(s.records().size()));
    for(auto& r:s.records()){
        w.word(r.trial.cut_bytes);w.digest(r.trial.plan);w.digest(r.candidate);
        w.word(static_cast<std::uint32_t>(r.trial.outcome));w.word(r.local_compatibility);
        w.word(static_cast<std::uint32_t>(r.runs.size()));for(auto& v:r.runs)run_write(w,v);
    }
    require(w.b.size()<=cap-32,"Checkpoint exceeds bound");
    w.digest(sha256(w.b));return w.b;
}
MemorySession decode_memory_session(View b,const CapacityEvidence& e,const Sha256& baseline,std::span<const MemoryPhase> phases){
    require(b.size()>=40&&b.size()<=cap,"Invalid checkpoint size");
    auto body=b.first(b.size()-32);auto digest=sha256(body);
    require(std::equal(digest.begin(),digest.end(),b.end()-32),"Checkpoint checksum differs");
    require(body[0]=='X'&&body[1]=='B'&&body[2]=='T'&&body[3]=='M'&&u32(body,4)==1,"Invalid checkpoint header");
    MemorySession s(e,baseline,{phases.begin(),phases.end()});
    Writer prefix;identity(prefix,e,baseline,phases);
    auto expected=slice(body,8,prefix.b.size());
    require(std::equal(prefix.b.begin(),prefix.b.end(),expected.begin()),"Checkpoint scope or evidence differs");
    Reader r{body,8+prefix.b.size()};
    auto count=r.word();require(count<=8,"Too many experiments");
    for(std::uint32_t i=0;i<count;++i){
        auto cut=r.word();auto plan=r.digest(),candidate=r.digest();auto outcome=static_cast<TrialOutcome>(r.word());
        auto compatible=r.flag();auto n=r.word();require(n<=max_runs,"Too many runs");
        std::vector<MemoryRun> runs;for(std::uint32_t j=0;j<n;++j)runs.push_back(run_read(r,e.scope));
        s.begin(cut,plan,candidate);
        if(outcome==TrialOutcome::pending)require(i+1==count&&!n&&!compatible,"Invalid pending record");
        else if(n){require(s.complete(candidate,std::move(runs),compatible)==outcome,"Checkpoint outcome does not replay");}
        else{
            require(!compatible&&(outcome==TrialOutcome::failed||outcome==TrialOutcome::inconclusive),"Invalid outcome without runs");
            s.fail(candidate,outcome==TrialOutcome::failed);
        }
    }
    require(r.pos==body.size(),"Trailing checkpoint bytes");return s;
}
std::string memory_session_json(const MemorySession& s){
    auto p=s.plan();std::ostringstream o;
    o<<"{\"schema\":\"xbetune-native-memory-session-v1\",\"source_sha256\":\""<<hex(s.evidence().scope.source)
     <<"\",\"relative_xbe\":"<<json_string(s.evidence().scope.relative_xbe)
     <<",\"retained_cut_bytes\":"<<p.retained_cut<<",\"failed_bound_bytes\":"<<p.failed_bound
     <<",\"trials\":"<<s.records().size()<<",\"next_cut_bytes\":";
    if(auto next=s.next_cut())o<<*next;else o<<"null";
    o<<",\"pending\":"<<(!s.records().empty()&&s.records().back().trial.outcome==TrialOutcome::pending?"true":"false")
     <<",\"physical_reclamation_verified\":false,\"hd_authorized\":false}";return o.str();
}
}
