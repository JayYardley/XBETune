#include "xbt/memory_policy.hpp"
#include <iostream>
using namespace xbt;
namespace {
void check(bool b,const char* why){if(!b)throw Error(why);}
Sha256 id(unsigned char b){Sha256 h{};h[0]=b;return h;}
constexpr std::uint32_t MiB=1024*1024;
MemoryScope scope(){return {id(1),id(2),id(3),"game/default.xbe"};}
MemoryRun run(unsigned char n,const Sha256& candidate,MemoryPhase phase,std::uint32_t min){
    MemoryRun r;r.scope=scope();r.run_id=id(n);r.candidate=candidate;r.phase=phase;
    r.local_phase_complete=r.fresh_counters=true;r.capture.source=r.scope.source;
    r.capture.candidate=candidate;r.capture.coherent=true;r.capture.state_bytes=metrics_state_bytes;
    MetricsSnapshot m;m.initialized=m.memory_valid=true;m.samples=4;m.total_pages=16384;
    m.free_pages=min+1;m.minimum_free_pages=min;r.capture.metrics=m;return r;
}
void capacity(){
    CapacityEvidence e{scope(),0x123456,32*MiB,24*MiB,2*MiB,true,true,true};
    auto p=plan_capacity(e,{});check(p.evidence_complete&&p.cuts.front()==minimum_capacity_cut&&p.cuts.back()==6*MiB,"initial bounded ladder");
    std::vector<CapacityTrial> h{{scope(),e.writer_va,e.original_bytes,2*MiB,TrialOutcome::works,id(4)},
        {scope(),e.writer_va,e.original_bytes,4*MiB,TrialOutcome::failed,id(5)}};
    p=plan_capacity(e,h);check(p.retained_cut==2*MiB&&p.failed_bound==4*MiB&&!p.cuts.empty()&&p.cuts.back()<4*MiB,"failed bound");
    h.push_back({scope(),e.writer_va,e.original_bytes,3*MiB,TrialOutcome::pending,id(6)});
    check(plan_capacity(e,h).cuts.empty(),"pending blocks escalation");
    h.back().scope.relative_xbe="other.xbe";check(!plan_capacity(e,h).cuts.empty(),"other member isolated");
    h.back().scope=scope();h.back().outcome=TrialOutcome::inconclusive;
    p=plan_capacity(e,h);for(auto n:p.cuts)check(n<3*MiB,"inconclusive blocks escalation");
    e.all_writers_observed=false;check(!plan_capacity(e,h).evidence_complete,"incomplete writers");
    e.all_writers_observed=true;e.observed_peak_bytes=0xffffffffu;check(!plan_capacity(e,h).evidence_complete,"overflow");
}
void comparison(){
    auto b=id(8),t=id(9);auto p=MemoryPhase::gameplay;auto f=MemoryPhase::movie;
    std::vector<MemoryRun> r{run(10,b,p,200),run(11,b,p,220),run(12,t,p,400),run(13,t,p,380),
        run(14,b,f,100),run(15,b,f,120),run(16,t,f,110),run(17,t,f,115)};
    const std::array phases{p,f};
    auto result=compare_memory(scope(),b,t,r,phases);
    check(result.comparable&&result.matched_phases==2&&result.conservative_gain_bytes==-10*4096,"worst phase signed delta");
    check(memory_comparison_json(result).find("\"hd_authorized\":false")!=std::string::npos,"no HD authorization");
    auto bad=r;bad.back().run_id=bad.front().run_id;check(!compare_memory(scope(),b,t,bad,phases).comparable,"duplicate runs");
    bad=r;bad.back().scope.relative_xbe="other.xbe";check(!compare_memory(scope(),b,t,bad,phases).comparable,"identity mismatch");
    bad=r;bad.back().capture.metrics->total_pages=32768;check(!compare_memory(scope(),b,t,bad,phases).comparable,"memory profile");
    bad=r;bad.pop_back();check(!compare_memory(scope(),b,t,bad,phases).comparable,"repeat coverage");
    bad=r;bad.back().fresh_counters=false;check(!compare_memory(scope(),b,t,bad,phases).comparable,"cumulative minimum");
    bad=r;bad.back().capture.coherent=false;check(!compare_memory(scope(),b,t,bad,phases).comparable,"torn read");
}
}
int main(){try{capacity();comparison();std::cout<<"native memory policy passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
