#include "xbt/display_pair.hpp"
#include <set>
#include <sstream>
namespace xbt {
namespace {
void require(bool b,const char* why){if(!b)throw Error(why);}
}
DisplayProbeComparison compare_display_probe_sessions(const std::filesystem::path& root,
        const std::filesystem::path& baseline_package,const std::filesystem::path& trial_package,
        const CombinedProbeRequest& request,const Xbe& original,const DisplayReductionReview& review,
        View base,View hardware,std::span<const ProbePhaseRun> runs,std::span<const MemoryPhase> phases,
        bool local_reviewed,const Limits& limits,std::stop_token stop){
    require(!stop.stop_requested()&&runs.size()<=128&&request.scope==review.scope&&original.hash()==request.scope.source&&
        sha256(base)==request.scope.configuration&&sha256(hardware)==request.scope.hardware_profile,
        "Display comparison scope differs");
    auto pair=verify_display_probe_pair(baseline_package,trial_package,request,review,limits,stop);
    auto raw=generate_display_experiment(original,review,limits,stop);
    require(raw.transaction.candidate==pair.raw_trial&&raw.plan==pair.display_plan,"Display raw trial differs");
    Xbe modified(std::move(raw.transaction.image));
    // Keep the verified transaction identities for device comparison;
    // only the image storage moved into the XBE.
    DisplayProbeComparison out;out.pair_id=pair.pair_id;out.candidate=pair.trial.candidate;
    out.minimum_nominal_saving=pair.minimum_nominal_saving;
    std::vector<ScopedPhaseReport> reports;std::set<Sha256> seen;
    bool all=!runs.empty();
    for(auto& run:runs){
        require(!stop.stop_requested()&&seen.insert(run.run_id).second,"Cancelled or repeated display run");
        auto report=run.trial?verify_collected_probe_session(root,trial_package,pair.trial_request,modified,base,hardware,run.run_id,limits,stop):
            verify_collected_probe_session(root,baseline_package,request,original,base,hardware,run.run_id,limits,stop);
        auto observed=compare_display_observations(raw,report,run.trial);
        out.requests.matched+=observed.matched;out.requests.missing+=observed.missing;
        out.requests.different+=observed.different;out.requests.failed+=observed.failed;
        all=all&&observed.all_requests_observed;
        reports.push_back({run,std::move(report)});
    }
    out.requests.all_requests_observed=all;
    out.measurements=compare_sampled_probes(request.scope,pair.raw_trial,pair.baseline.candidate,pair.trial.candidate,reports,phases);
    auto& m=out.measurements;
    out.retain_for_experiment=local_reviewed&&all&&m.comparable&&m.all_local_compatible&&m.all_recorders_usable&&!m.observed_failure&&
        m.conservative_gain_bytes>=minimum_capacity_cut&&m.conservative_rate_delta>=0;
    out.reason=out.retain_for_experiment?"Retain for further experiments only: matched device requests and reviewed conservative sampled gain":
        "Insufficient, mismatched or regressed sampled evidence; do not retain";
    require(!stop.stop_requested(),"Display comparison cancelled");return out;
}
std::string display_probe_comparison_json(const DisplayProbeComparison& r){
    std::ostringstream o;
    o<<"{\"schema\":\"xbetune-native-display-probe-comparison-v1\",\"pair_id\":\""<<hex(r.pair_id)
     <<"\",\"candidate\":\""<<hex(r.candidate)<<"\",\"minimum_nominal_saving_bytes\":"<<r.minimum_nominal_saving
     <<",\"retain_for_experiment\":"<<(r.retain_for_experiment?"true":"false")
     <<",\"matched_requests\":"<<r.requests.matched<<",\"missing_requests\":"<<r.requests.missing
     <<",\"different_requests\":"<<r.requests.different<<",\"failed_requests\":"<<r.requests.failed
     <<",\"all_requests_observed\":"<<(r.requests.all_requests_observed?"true":"false")
     <<",\"patch_authorized\":false,\"hd_authorized\":false,\"scanout_verified\":false,\"reason\":"<<json_string(r.reason)
     <<",\"measurements\":"<<probe_capacity_comparison_json(r.measurements)<<'}';return o.str();
}
}
