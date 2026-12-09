#include "xbt/secondary_pair.hpp"
#include <algorithm>
#include <map>
#include <set>
#include <sstream>
namespace xbt {
namespace {
void require(bool b,const char* why){if(!b)throw Error(why);}
}
SecondaryProbeComparison compare_secondary_probe_sessions(const std::filesystem::path& root,
        const std::filesystem::path& baseline_package,const std::filesystem::path& trial_package,
        const CombinedProbeRequest& request,const Xbe& original,const SecondaryFormatReview& review,
        View base,View hardware,std::span<const ProbePhaseRun> runs,std::span<const MemoryPhase> phases,
        bool local_reviewed,const Limits& limits,std::stop_token stop){
    require(!stop.stop_requested()&&runs.size()<=128&&request.scope==review.scope&&original.hash()==request.scope.source&&
        sha256(base)==request.scope.configuration&&sha256(hardware)==request.scope.hardware_profile,"Secondary comparison scope differs");
    auto pair=verify_secondary_probe_pair(baseline_package,trial_package,request,review,limits,stop);
    auto raw=generate_secondary_format_experiment(original,review,limits,stop);
    require(raw.transaction.candidate==pair.raw_trial&&raw.plan==pair.format_plan,"Secondary raw trial differs");
    Xbe modified(std::move(raw.transaction.image));
    SecondaryProbeComparison out;out.pair_id=pair.pair_id;out.candidate=pair.trial.candidate;
    std::vector<ScopedPhaseReport> reports;std::set<Sha256> seen;
    std::map<std::pair<MemoryPhase,std::uint32_t>,SecondarySiteComparison> counts;
    bool matching=!runs.empty();
    for(auto& run:runs){
        require(!stop.stop_requested()&&seen.insert(run.run_id).second,"Cancelled or repeated secondary run");
        auto report=run.trial?verify_collected_probe_session(root,trial_package,pair.trial_request,modified,base,hardware,run.run_id,limits,stop):
            verify_collected_probe_session(root,baseline_package,request,original,base,hardware,run.run_id,limits,stop);
        const SurfaceLedgerSnapshot* ledger=nullptr;
        for(auto& row:report.observations)if(row.spec.kind==ProbeKind::surface&&row.acquisition==ProbeAcquisition::publication&&row.generation)
            ledger=std::get_if<SurfaceLedgerSnapshot>(&row.value);
        if(!ledger||!ledger->coherent||!ledger->usable||ledger->pending||ledger->faults||ledger->failures)matching=false;
        else for(auto& edit:raw.edits){
            auto& s=edit.original;
            auto site=std::find_if(ledger->live_sites.begin(),ledger->live_sites.end(),[&](auto& v){return v.creation_site==s.call_va;});
            auto expected=surface_cost({s.width,s.height,run.trial?edit.new_format:s.format});
            if(!expected||site==ledger->live_sites.end()||!site->live_objects||site->unknown_live_objects||
                std::uint64_t(site->live_objects)*expected->bytes!=site->known_live_bytes){matching=false;continue;}
            auto [it,added]=counts.emplace(std::pair{run.phase,s.call_va},SecondarySiteComparison{run.phase,s.call_va,site->live_objects,
                std::uint64_t(site->live_objects)*edit.nominal_saving});
            if(!added&&it->second.live_objects!=site->live_objects)matching=false;
        }
        reports.push_back({run,std::move(report)});
    }
    out.measurements=compare_sampled_probes(request.scope,pair.raw_trial,pair.baseline.candidate,pair.trial.candidate,reports,phases);
    if(counts.size()!=phases.size()*raw.edits.size()||!out.measurements.comparable)matching=false;
    out.matching_live_inventory=matching;
    if(matching)for(auto& [key,v]:counts){(void)key;out.sites.push_back(v);}
    auto& m=out.measurements;
    out.retain_for_experiment=local_reviewed&&matching&&m.comparable&&m.all_local_compatible&&m.all_recorders_usable&&!m.observed_failure&&
        m.conservative_gain_bytes>=minimum_capacity_cut&&m.conservative_rate_delta>=0;
    out.reason=out.retain_for_experiment?"Retain for further experiments only: matching selected live counts and conservative sampled gain":
        "Insufficient, mismatched or regressed sampled evidence; do not retain";
    require(!stop.stop_requested(),"Secondary comparison cancelled");return out;
}
std::string secondary_probe_comparison_json(const SecondaryProbeComparison& r){
    std::ostringstream o;o<<"{\"schema\":\"xbetune-native-secondary-probe-comparison-v1\",\"pair_id\":\""<<hex(r.pair_id)
        <<"\",\"candidate\":\""<<hex(r.candidate)<<"\",\"matching_live_inventory\":"<<(r.matching_live_inventory?"true":"false")
        <<",\"retain_for_experiment\":"<<(r.retain_for_experiment?"true":"false")
        <<",\"physical_reclamation_verified\":false,\"effective_format_verified\":false,\"patch_authorized\":false,\"hd_authorized\":false,\"reason\":"<<json_string(r.reason)<<",\"sites\":[";
    bool comma=false;for(auto& s:r.sites){if(comma)o<<',';comma=true;
        o<<"{\"phase\":"<<static_cast<unsigned>(s.phase)<<",\"creation_site\":"<<s.site<<",\"live_objects\":"<<s.live_objects
         <<",\"nominal_live_saving_bytes\":"<<s.nominal_live_saving<<'}';
    }
    o<<"],\"measurements\":"<<probe_capacity_comparison_json(r.measurements)<<'}';return o.str();
}
}
