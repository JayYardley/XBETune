#include "xbt/offline_capacity.hpp"
#include <algorithm>
#include <set>
#include <sstream>
namespace xbt {
namespace {
void require(bool b,const char* why){if(!b)throw Error(why);}
bool nz(View b){return std::any_of(b.begin(),b.end(),[](auto v){return v!=0;});}
}
// Kept out of the legacy public completion API. Only replay of the
// independently reconstructed offline pair calls this path.
struct OfflineCampaignAccess {
    static void complete(MemorySession& s,const Sha256& candidate,TrialOutcome outcome,
            std::span<const ProbePhaseRun> runs,bool compatible){
        auto& record=s.pending(candidate);
        require(outcome==TrialOutcome::works||outcome==TrialOutcome::failed||outcome==TrialOutcome::inconclusive,"Invalid offline outcome");
        record.offline_sampled=true;record.trial.outcome=outcome;record.local_compatibility=compatible;
        for(auto& run:runs)record.offline_run_ids.push_back(run.run_id);
    }
};
OfflineCapacityCampaign replay_offline_capacity(const std::filesystem::path& root,
        const std::filesystem::path& base_dir,const CombinedProbeRequest& request,const Xbe& original,
        const CapacityEvidence& evidence,std::span<const MemoryPhase> phases,const CapacityProbeReview& review,
        View base,View hardware,std::span<const OfflineCapacityStep> steps,const Limits& limits,std::stop_token stop){
    require(!stop.stop_requested()&&steps.size()<=8&&request.scope==evidence.scope&&original.hash()==evidence.scope.source&&
        sha256(base)==evidence.scope.configuration&&sha256(hardware)==evidence.scope.hardware_profile&&
        request.driver&&request.driver->reusable_run&&request.metrics,"Invalid offline campaign scope");
    auto baseline=verify_combined_probes(base_dir,request,limits,stop);
    OfflineCapacityCampaign out{MemorySession(evidence,baseline.candidate,{phases.begin(),phases.end()}),{},std::nullopt};
    std::set<Sha256> used;
    for(auto& step:steps){
        require(!stop.stop_requested()&&out.planning.next_cut().has_value()&&step.runs.size()<=64,"No next bounded offline experiment");
        // Hard failures are deliberately separate from incomplete reports.
        // A failed boot may produce no report; never fabricate one.
        require(!step.local_hard_failure||step.runs.empty(),"Hard-failure step must not mix unverified run declarations");
        auto pair=verify_capacity_probe_pair(base_dir,step.trial_package,request,out.planning,review,limits,stop);
        for(auto& run:step.runs)require(nz(run.run_id)&&used.insert(run.run_id).second,"Repeated offline campaign run");
        OfflineCapacityDecision d;d.pair_id=pair.pair_id;d.candidate=pair.trial.candidate;d.cut_bytes=pair.cut_bytes;
        if(step.local_hard_failure){
            require(step.local_qualification_reviewed,"Explicit reviewed local hard failure required");
            d.outcome=TrialOutcome::failed;d.reason="Reviewed local hard failure; no report inferred";
        }else if(step.runs.empty()){
            d.reason="No collected observations; escalation blocked";
        }else{
            d.comparison=compare_capacity_probe_sessions(root,base_dir,step.trial_package,request,pair.trial_request,
                original,out.planning,review,base,hardware,step.runs,limits,stop);
            auto& m=d.comparison;
            if(step.local_qualification_reviewed&&m.comparable&&m.all_local_compatible&&m.all_recorders_usable&&!m.observed_failure&&
                m.conservative_gain_bytes>=minimum_capacity_cut&&m.conservative_rate_delta>=0){
                d.outcome=TrialOutcome::works;d.reason="Retain for further experiments: reviewed local compatibility and conservative sampled gain";
            }else d.reason="Insufficient or regressed sampled evidence; escalation blocked";
        }
        out.planning.begin(pair.cut_bytes,pair.pair_id,pair.trial.candidate);
        OfflineCampaignAccess::complete(out.planning,pair.trial.candidate,d.outcome,step.runs,d.outcome==TrialOutcome::works);
        out.decisions.push_back(std::move(d));
    }
    auto plan=out.planning.plan();
    for(auto& d:out.decisions)if(d.outcome==TrialOutcome::works&&d.cut_bytes==plan.retained_cut)out.retained_experiment=d.candidate;
    require(!stop.stop_requested(),"Offline campaign cancelled");return out;
}
std::string offline_capacity_json(const OfflineCapacityCampaign& c){
    auto p=c.planning.plan();std::ostringstream o;
    o<<"{\"schema\":\"xbetune-native-offline-capacity-campaign-v1\",\"retained_cut_bytes\":"<<p.retained_cut
      <<",\"failed_bound_bytes\":"<<p.failed_bound<<",\"next_cut_bytes\":";
    if(auto n=c.planning.next_cut())o<<*n;else o<<"null";
    o<<",\"retained_experimental_candidate\":";
    if(c.retained_experiment)o<<json_string(hex(*c.retained_experiment));else o<<"null";
    o<<",\"patch_authorized\":false,\"hd_authorized\":false,\"runtime_identity_verified\":false,\"phase_verified\":false,\"decisions\":[";
    bool comma=false;for(auto& d:c.decisions){
        if(comma)o<<',';comma=true;
        o<<"{\"pair_id\":\""<<hex(d.pair_id)<<"\",\"candidate\":\""<<hex(d.candidate)<<"\",\"cut_bytes\":"<<d.cut_bytes
         <<",\"outcome\":"<<static_cast<unsigned>(d.outcome)<<",\"reason\":"<<json_string(d.reason)
         <<",\"comparison\":"<<probe_capacity_comparison_json(d.comparison)<<'}';
    }
    o<<"]}";return o.str();
}
}
