#include "xbt/memory_policy.hpp"
#include <algorithm>
#include <limits>
#include <map>
#include <set>
#include <sstream>
namespace xbt {
namespace {
bool nonzero(const Sha256& h){return std::any_of(h.begin(),h.end(),[](auto v){return v!=0;});}
bool valid_scope(const MemoryScope& s){
    if(!nonzero(s.source)||!nonzero(s.hardware_profile)||!nonzero(s.configuration)||
       s.relative_xbe.empty()||s.relative_xbe.size()>1024||
       !s.relative_xbe.ends_with(".xbe"))return false;
    std::size_t start=0;
    while(start<s.relative_xbe.size()){
        auto end=s.relative_xbe.find('/',start);
        if(end==std::string::npos)end=s.relative_xbe.size();
        auto part=s.relative_xbe.substr(start,end-start);
        if(part.empty()||part=="."||part=="..")return false;
        for(unsigned char c:part)if(c<32||c==127||c==92||c==':'||(c>='A'&&c<='Z'))return false;
        start=end+1;
    }
    return true;
}
bool aligned(std::uint32_t n){return n%memory_page_bytes==0;}
bool valid_phase(MemoryPhase p){
    return p==MemoryPhase::menu||p==MemoryPhase::gameplay||p==MemoryPhase::transition||p==MemoryPhase::movie;
}
}
CapacityPlan plan_capacity(const CapacityEvidence& e,std::span<const CapacityTrial> history){
    CapacityPlan r;
    if(history.size()>128||!valid_scope(e.scope)||!e.writer_va||!aligned(e.original_bytes)||
       !e.original_bytes||!e.observed_peak_bytes||!e.reserve_bytes||!e.all_writers_observed||
       !e.complete_phase_coverage||!e.exact_capacity_consumer)return r;
    const auto floor=std::uint64_t(e.observed_peak_bytes)+e.reserve_bytes;
    if(floor>=e.original_bytes)return r;
    const auto available=static_cast<std::uint32_t>((e.original_bytes-floor)/memory_page_bytes*memory_page_bytes);
    if(available<minimum_capacity_cut)return r;
    std::map<Sha256,std::uint32_t> ids;
    std::set<std::uint32_t> attempted;
    unsigned relevant=0;
    for(const auto& t:history){
        if(t.scope!=e.scope||t.writer_va!=e.writer_va||t.original_bytes!=e.original_bytes)continue;
        if(!nonzero(t.plan)||!aligned(t.cut_bytes)||t.cut_bytes<minimum_capacity_cut||
           t.cut_bytes>=e.original_bytes||
           (t.outcome!=TrialOutcome::pending&&t.outcome!=TrialOutcome::works&&
            t.outcome!=TrialOutcome::failed&&t.outcome!=TrialOutcome::inconclusive))return {};
        auto [it,inserted]=ids.emplace(t.plan,t.cut_bytes);
        if(!inserted&&it->second!=t.cut_bytes)return {};
        attempted.insert(t.cut_bytes);++relevant;
        if(t.outcome==TrialOutcome::failed)
            r.failed_bound=r.failed_bound?std::min(r.failed_bound,t.cut_bytes):t.cut_bytes;
    }
    for(const auto& t:history){
        if(t.scope!=e.scope||t.writer_va!=e.writer_va||t.original_bytes!=e.original_bytes||
           t.outcome!=TrialOutcome::works||t.cut_bytes>available||
           (r.failed_bound&&t.cut_bytes>=r.failed_bound))continue;
        bool revoked=false;
        for(const auto& other:history)
            if(other.scope==e.scope&&other.writer_va==e.writer_va&&other.original_bytes==e.original_bytes&&
               other.plan==t.plan&&other.outcome==TrialOutcome::failed)revoked=true;
        if(!revoked)r.retained_cut=std::max(r.retained_cut,t.cut_bytes);
    }
    r.evidence_complete=true;
    // One unresolved experiment per family, at most eight local attempts.
    if(relevant>=8)return r;
    for(const auto& t:history)
        if(t.scope==e.scope&&t.writer_va==e.writer_va&&t.original_bytes==e.original_bytes&&t.outcome==TrialOutcome::pending)return r;
    const auto ceiling=r.failed_bound?std::min(available,r.failed_bound-memory_page_bytes):available;
    if(ceiling<=r.retained_cut)return r;
    auto add=[&](std::uint32_t n){
        n=n/memory_page_bytes*memory_page_bytes;
        if(n>=minimum_capacity_cut&&n>r.retained_cut&&n<=ceiling&&!attempted.contains(n)&&
           std::find(r.cuts.begin(),r.cuts.end(),n)==r.cuts.end())r.cuts.push_back(n);
    };
    if(!r.retained_cut){add(minimum_capacity_cut);add(ceiling/4);add(ceiling/2);}
    else add(r.retained_cut+(ceiling-r.retained_cut)/2);
    add(ceiling);
    // Inconclusive observations don't authorize escalation.
    for(const auto& t:history)
        if(t.scope==e.scope&&t.writer_va==e.writer_va&&t.original_bytes==e.original_bytes&&t.outcome==TrialOutcome::inconclusive)
            r.cuts.erase(std::remove_if(r.cuts.begin(),r.cuts.end(),[&](auto n){return n>=t.cut_bytes;}),r.cuts.end());
    std::sort(r.cuts.begin(),r.cuts.end());
    return r;
}
MemoryComparison compare_memory(const MemoryScope& scope,const Sha256& baseline,const Sha256& trial,
        std::span<const MemoryRun> runs,std::span<const MemoryPhase> required){
    auto fail=[](const char* why){MemoryComparison r;r.reason=why;return r;};
    if(!valid_scope(scope)||!nonzero(baseline)||!nonzero(trial)||baseline==trial||
       runs.size()>128||required.empty()||required.size()>4)return fail("Invalid comparison identity or bounds");
    std::set<MemoryPhase> phases;
    for(auto p:required)if(!valid_phase(p)||!phases.insert(p).second)return fail("Invalid required phases");
    std::set<Sha256> seen;
    std::optional<std::uint32_t> total;
    for(const auto& run:runs){
        if(run.scope!=scope||(run.candidate!=baseline&&run.candidate!=trial)||!phases.contains(run.phase))
            return fail("Unmatched executable, configuration, hardware or phase");
        const auto& c=run.capture;
        if(!nonzero(run.run_id)||!seen.insert(run.run_id).second||c.source!=scope.source||
           c.candidate!=run.candidate||!c.coherent||c.state_bytes!=metrics_state_bytes||
           !c.metrics||!run.local_phase_complete||!run.fresh_counters)
            return fail("Incomplete, reused or incoherent capture");
        const auto& m=*c.metrics;
        if(!m.initialized||!m.memory_valid||m.samples<2||m.total_pages==0||m.total_pages>65536||
           m.free_pages>m.total_pages||m.minimum_free_pages>m.free_pages)
            return fail("Invalid free-page observation");
        if(total&&*total!=m.total_pages)return fail("Reported total memory differs");
        total=m.total_pages;
    }
    MemoryComparison out;out.conservative_gain_bytes=std::numeric_limits<std::int64_t>::max();
    for(auto phase:required){
        unsigned nb=0,nt=0;std::uint32_t best_baseline=0,worst_trial=std::numeric_limits<std::uint32_t>::max();
        for(const auto& run:runs)if(run.phase==phase){
            const auto pages=run.capture.metrics->minimum_free_pages;
            if(run.candidate==baseline){++nb;best_baseline=std::max(best_baseline,pages);}
            else{++nt;worst_trial=std::min(worst_trial,pages);}
        }
        if(nb<2||nt<2)return fail("Need two independent local runs per variant and phase");
        auto gain=(std::int64_t(worst_trial)-best_baseline)*memory_page_bytes;
        if(gain<out.conservative_gain_bytes){
            out.conservative_gain_bytes=gain;out.baseline_min_pages=best_baseline;out.trial_min_pages=worst_trial;
        }
        ++out.matched_phases;
    }
    out.comparable=true;out.reason="Conservative local sampled minimum difference; not physical reclamation or HD qualification";
    return out;
}
std::string memory_comparison_json(const MemoryComparison& r){
    std::ostringstream o;
    o<<"{\"schema\":\"xbetune-native-memory-comparison-v1\",\"comparable\":"<<(r.comparable?"true":"false")
     <<",\"conservative_gain_bytes\":";
    if(r.comparable)o<<r.conservative_gain_bytes;else o<<"null";
    o<<",\"matched_phases\":"<<r.matched_phases<<",\"baseline_min_pages\":"<<r.baseline_min_pages
     <<",\"trial_min_pages\":"<<r.trial_min_pages<<",\"physical_reclamation_verified\":false,\"hd_authorized\":false,\"reason\":"
     <<json_string(r.reason)<<'}';
    return o.str();
}
}
