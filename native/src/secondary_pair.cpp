#include "xbt/secondary_pair.hpp"
#include <algorithm>
#include <map>
#include <set>
#include <sstream>
#include <type_traits>
namespace xbt {
namespace {
void require(bool b,const char* why){if(!b)throw Error(why);}
}
struct ComparedSurface{SecondaryFormatSite original;std::uint64_t before{},after{};};
template<class Review> SecondaryProbeComparison compare_secondary_impl(const std::filesystem::path& root,
        const std::filesystem::path& baseline_package,const std::filesystem::path& trial_package,
        const CombinedProbeRequest& request,const Xbe& original,const Review& review,
        View base,View hardware,std::span<const ProbePhaseRun> runs,std::span<const MemoryPhase> phases,
        bool local_reviewed,const Limits& limits,std::stop_token stop){
    require(!stop.stop_requested()&&runs.size()<=128&&request.scope==review.scope&&original.hash()==request.scope.source&&
        sha256(base)==request.scope.configuration&&sha256(hardware)==request.scope.hardware_profile,"Secondary comparison scope differs");
    constexpr bool resize=std::is_same_v<Review,SecondaryResizeReview>;
    auto pair=[&](){
        if constexpr(resize)return verify_secondary_resize_pair(baseline_package,trial_package,request,review,limits,stop);
        else return verify_secondary_probe_pair(baseline_package,trial_package,request,review,limits,stop);
    }();
    std::vector<ComparedSurface> selected;
    auto tx=[&](){
        auto add=[&](const SecondaryFormatSite& s,std::uint32_t w,std::uint32_t h,std::uint32_t f){
            auto before=surface_cost({s.width,s.height,s.format}),after=surface_cost({w,h,f});
            require(before&&after&&before->bytes>after->bytes,"Invalid compared surface extent");
            selected.push_back({s,before->bytes,after->bytes});
        };
        if constexpr(resize){
            auto raw=generate_secondary_resize(original,review,limits,stop);
            require(raw.transaction.candidate==pair.raw_trial&&raw.plan==pair.resize_plan,"Resize raw trial differs");
            add(review.color,raw.width,raw.height,review.color.format);
            if(review.depth)add(*review.depth,raw.width,raw.height,review.depth->format);
            return std::move(raw.transaction);
        }else{
            auto raw=generate_secondary_format_experiment(original,review,limits,stop);
            require(raw.transaction.candidate==pair.raw_trial&&raw.plan==pair.format_plan,"Secondary raw trial differs");
            for(auto& e:raw.edits)add(e.original,e.original.width,e.original.height,e.new_format);
            return std::move(raw.transaction);
        }
    }();
    Xbe modified(std::move(tx.image));
    SecondaryProbeComparison out;out.pair_id=pair.pair_id;out.candidate=pair.trial.candidate;
    std::vector<ScopedPhaseReport> reports;std::set<Sha256> seen;
    std::map<std::pair<MemoryPhase,std::uint32_t>,SecondarySiteComparison> counts;
    std::map<MemoryPhase,std::vector<SurfaceSiteUsage>> unchanged;
    bool matching=!runs.empty();
    for(auto& run:runs){
        require(!stop.stop_requested()&&seen.insert(run.run_id).second,"Cancelled or repeated secondary run");
        auto report=run.trial?verify_collected_probe_session(root,trial_package,pair.trial_request,modified,base,hardware,run.run_id,limits,stop):
            verify_collected_probe_session(root,baseline_package,request,original,base,hardware,run.run_id,limits,stop);
        const SurfaceLedgerSnapshot* ledger=nullptr;
        for(auto& row:report.observations)if(row.spec.kind==ProbeKind::surface&&row.acquisition==ProbeAcquisition::publication&&row.generation)
            ledger=std::get_if<SurfaceLedgerSnapshot>(&row.value);
        if(!ledger||!ledger->coherent||!ledger->usable||ledger->pending||ledger->faults||ledger->failures)matching=false;
        else {
        if constexpr(resize){
            std::vector<SurfaceSiteUsage> other;
            for(auto& v:ledger->live_sites)if(std::none_of(selected.begin(),selected.end(),[&](auto& e){return e.original.call_va==v.creation_site;}))other.push_back(v);
            auto [it,added]=unchanged.emplace(run.phase,other);if(!added&&it->second!=other)matching=false;
        }
        for(auto& edit:selected){
            auto& s=edit.original;
            auto site=std::find_if(ledger->live_sites.begin(),ledger->live_sites.end(),[&](auto& v){return v.creation_site==s.call_va;});
            auto expected=run.trial?edit.after:edit.before;
            if(!expected||site==ledger->live_sites.end()||!site->live_objects||site->unknown_live_objects||
                std::uint64_t(site->live_objects)*expected!=site->known_live_bytes){matching=false;continue;}
            auto [it,added]=counts.emplace(std::pair{run.phase,s.call_va},SecondarySiteComparison{run.phase,s.call_va,site->live_objects,
                std::uint64_t(site->live_objects)*(edit.before-edit.after)});
            if(!added&&it->second.live_objects!=site->live_objects)matching=false;
        }
        }
        reports.push_back({run,std::move(report)});
    }
    out.measurements=compare_sampled_probes(request.scope,pair.raw_trial,pair.baseline.candidate,pair.trial.candidate,reports,phases);
    if(counts.size()!=phases.size()*selected.size()||!out.measurements.comparable)matching=false;
    out.matching_live_inventory=matching;
    if(matching)for(auto& [key,v]:counts){(void)key;out.sites.push_back(v);}
    auto& m=out.measurements;
    out.retain_for_experiment=local_reviewed&&matching&&m.comparable&&m.all_local_compatible&&m.all_recorders_usable&&!m.observed_failure&&
        m.conservative_gain_bytes>=minimum_capacity_cut&&m.conservative_rate_delta>=0;
    out.reason=out.retain_for_experiment?"Retain for further experiments only: matching selected live counts and conservative sampled gain":
        "Insufficient, mismatched or regressed sampled evidence; do not retain";
    require(!stop.stop_requested(),"Secondary comparison cancelled");return out;
}
SecondaryProbeComparison compare_secondary_probe_sessions(const std::filesystem::path& root,
        const std::filesystem::path& baseline_package,const std::filesystem::path& trial_package,
        const CombinedProbeRequest& request,const Xbe& original,const SecondaryFormatReview& review,
        View base,View hardware,std::span<const ProbePhaseRun> runs,std::span<const MemoryPhase> phases,
        bool local_reviewed,const Limits& limits,std::stop_token stop){
    return compare_secondary_impl(root,baseline_package,trial_package,request,original,review,base,hardware,runs,phases,local_reviewed,limits,stop);
}
SecondaryProbeComparison compare_secondary_resize_sessions(const std::filesystem::path& root,
        const std::filesystem::path& baseline_package,const std::filesystem::path& trial_package,
        const CombinedProbeRequest& request,const Xbe& original,const SecondaryResizeReview& review,
        View base,View hardware,std::span<const ProbePhaseRun> runs,std::span<const MemoryPhase> phases,
        bool local_reviewed,const Limits& limits,std::stop_token stop){
    return compare_secondary_impl(root,baseline_package,trial_package,request,original,review,base,hardware,runs,phases,local_reviewed,limits,stop);
}
std::string secondary_probe_comparison_json(const SecondaryProbeComparison& r){
    std::ostringstream o;o<<"{\"schema\":\"xbetune-native-secondary-probe-comparison-v1\",\"pair_id\":\""<<hex(r.pair_id)
        <<"\",\"candidate\":\""<<hex(r.candidate)<<"\",\"matching_live_inventory\":"<<(r.matching_live_inventory?"true":"false")
        <<",\"retain_for_experiment\":"<<(r.retain_for_experiment?"true":"false")
        <<",\"physical_reclamation_verified\":false,\"effective_format_verified\":false,\"effective_viewport_verified\":false,\"patch_authorized\":false,\"hd_authorized\":false,\"reason\":"<<json_string(r.reason)<<",\"sites\":[";
    bool comma=false;for(auto& s:r.sites){if(comma)o<<',';comma=true;
        o<<"{\"phase\":"<<static_cast<unsigned>(s.phase)<<",\"creation_site\":"<<s.site<<",\"live_objects\":"<<s.live_objects
         <<",\"nominal_live_saving_bytes\":"<<s.nominal_live_saving<<'}';
    }
    o<<"],\"measurements\":"<<probe_capacity_comparison_json(r.measurements)<<'}';return o.str();
}
}
