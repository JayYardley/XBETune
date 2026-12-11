#include "xbt/memory_session.hpp"
#include <iostream>
using namespace xbt;
namespace {
void check(bool b,const char* s){if(!b)throw Error(s);}
template<class F>void rejects(F f){try{f();}catch(const Error&){return;}throw Error("Expected refusal");}
Sha256 id(unsigned char x){Sha256 h{};h[0]=x;return h;}
constexpr std::uint32_t MiB=1024*1024;
CapacityEvidence evidence(){return {{id(1),id(2),id(3),"disc/default.xbe"},0x123400,32*MiB,24*MiB,2*MiB,true,true,true};}
const std::vector phases{MemoryPhase::menu,MemoryPhase::gameplay,MemoryPhase::transition,MemoryPhase::movie};
std::vector<MemoryRun> runs(const MemoryScope& scope,Sha256 candidate,unsigned char start,bool positive){
    std::vector<MemoryRun> out;
    for(auto p:phases)for(unsigned i=0;i<4;++i){
        MemoryRun r;r.scope=scope;r.phase=p;r.run_id=id(start++);r.candidate=i<2?id(4):candidate;
        r.local_phase_complete=r.fresh_counters=true;r.capture.source=scope.source;r.capture.candidate=r.candidate;
        r.capture.coherent=true;r.capture.state_bytes=metrics_state_bytes;MetricsSnapshot m;
        m.initialized=m.memory_valid=true;m.samples=4;m.total_pages=16384;
        m.minimum_free_pages=i<2?100u:(positive?200u:90u);m.free_pages=m.minimum_free_pages+1;
        r.capture.metrics=m;out.push_back(r);
    }return out;
}
void suite(){
    auto e=evidence();MemorySession s(e,id(4),phases);
    check(s.next_cut()==minimum_capacity_cut,"initial cut");
    rejects([&]{s.begin(6*MiB,id(5),id(6));});
    s.begin(*s.next_cut(),id(5),id(6));check(!s.next_cut(),"pending");
    auto checkpoint=encode_memory_session(s);
    auto resumed=decode_memory_session(checkpoint,e,id(4),phases);
    check(encode_memory_session(resumed)==checkpoint,"pending roundtrip");
    rejects([&]{resumed.fail(id(7),true);});
    check(resumed.complete(id(6),runs(e.scope,id(6),20,true),true)==TrialOutcome::works,"positive comparison");
    check(resumed.plan().retained_cut==minimum_capacity_cut,"retained");
    auto next=*resumed.next_cut();resumed.begin(next,id(7),id(8));
    rejects([&]{resumed.complete(id(8),runs(e.scope,id(8),20,true),true);});
    resumed.fail(id(8),true);
    check(resumed.plan().failed_bound==next&&resumed.plan().retained_cut==minimum_capacity_cut,"retain under failure");
    auto b=encode_memory_session(resumed);auto final=decode_memory_session(b,e,id(4),phases);
    check(encode_memory_session(final)==b,"completed roundtrip");
    auto wrong=e;wrong.scope.relative_xbe="other.xbe";rejects([&]{decode_memory_session(b,wrong,id(4),phases);});
    wrong=e;wrong.reserve_bytes+=4096;rejects([&]{decode_memory_session(b,wrong,id(4),phases);});
    b[10]^=1;rejects([&]{decode_memory_session(b,e,id(4),phases);});
    b.pop_back();rejects([&]{decode_memory_session(b,e,id(4),phases);});
    MemorySession negative(e,id(4),phases);negative.begin(*negative.next_cut(),id(9),id(10));
    check(negative.complete(id(10),runs(e.scope,id(10),50,false),true)==TrialOutcome::inconclusive,"negative not retained");
    check(!negative.next_cut(),"inconclusive bound");
    MemorySession partial(e,id(4),phases);partial.begin(*partial.next_cut(),id(9),id(10));
    check(partial.complete(id(10),runs(e.scope,id(10),50,true),false)==TrialOutcome::inconclusive,"compatibility needed");
    check(memory_session_json(final).find("\"hd_authorized\":false")!=std::string::npos,"no qualification");
}
}
int main(){try{suite();std::cout<<"native memory session passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
