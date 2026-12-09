#include "xbt/probe_comparison.hpp"
#include <iostream>
using namespace xbt;
namespace {
void check(bool v,const char* why){if(!v)throw Error(why);}
Sha256 id(unsigned n){return sha256(Bytes{static_cast<std::uint8_t>(n)});}
void suite(){
    MemoryScope scope{id(1),id(2),id(3),"default.xbe"};auto raw=id(4),base=id(5),trial=id(6);
    const std::array<MemoryPhase,2> phases{MemoryPhase::menu,MemoryPhase::gameplay};
    std::vector<ScopedPhaseReport> runs;
    unsigned index=10;
    for(auto phase:phases)for(bool t:{false,true})for(unsigned i=0;i<2;++i){
        auto run=id(index++);ProbeReport r;
        r.intended={scope,t?trial:base,id(t?8:7),run,{{ProbeKind::metrics,0,0},{ProbeKind::ledger,0,0}}};
        r.intended.scope.source=t?raw:scope.source;r.intended.scope.configuration=run;
        r.report_hash=id(index++);r.sequence=1;r.mailbox_report=true;
        MetricsSnapshot m;m.initialized=m.memory_valid=true;m.samples=2;m.total_pages=16384;
        m.minimum_free_pages=(t?2000u:1000u)+i*100u;m.free_pages=m.minimum_free_pages+100;
        m.calls_per_second=(t?59u:60u)+i;
        r.observations.push_back({r.intended.probes[0],std::optional<MetricsSnapshot>{m},ProbeAcquisition::publication,1});
        LedgerSnapshot ledger;ledger.usable=ledger.coherent=true;
        r.observations.push_back({r.intended.probes[1],ledger,ProbeAcquisition::publication,1});
        runs.push_back({{run,phase,t,true,true},std::move(r)});
    }
    auto compare=[&](const auto& v){return compare_sampled_probes(scope,raw,base,trial,v,phases);};
    auto r=compare(runs);
    check(r.comparable&&r.conservative_gain_bytes==900*4096&&r.conservative_rate_delta==-2&&r.phases.size()==2&&r.all_local_compatible,"conservative per-phase differences");
    auto bad=runs;bad.pop_back();check(!compare(bad).comparable,"missing phase run");
    bad=runs;bad[1]=bad[0];check(!compare(bad).comparable,"duplicate run");
    bad=runs;bad[0].declaration.local_phase_complete=false;check(!compare(bad).comparable,"incomplete phase");
    bad=runs;bad[0].report.observations[0].acquisition=ProbeAcquisition::unavailable;check(!compare(bad).comparable,"missing metrics");
    bad=runs;bad[0].report.intended.scope.hardware_profile=id(99);check(!compare(bad).comparable,"wrong hardware");
    bad=runs;bad[2].report.intended.scope.source=scope.source;check(!compare(bad).comparable,"wrong raw trial");
    bad=runs;bad[2].declaration.local_compatible=false;
    std::get<LedgerSnapshot>(bad[2].report.observations[1].value).pool.failures=1;
    auto risk=compare(bad);check(risk.comparable&&!risk.all_local_compatible&&risk.observed_failure,"local failure flags");
    check(probe_capacity_comparison_json(r).find("\"patch_authorized\":false")!=std::string::npos,"no patch authority");
}
}
int main(){try{suite();std::cout<<"native sampled probe comparison passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
