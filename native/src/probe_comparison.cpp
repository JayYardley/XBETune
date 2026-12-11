#include "xbt/probe_comparison.hpp"
#include <algorithm>
#include <limits>
#include <set>
#include <sstream>
#include <type_traits>
namespace xbt {
namespace {
bool nz(View b){return std::any_of(b.begin(),b.end(),[](auto v){return v!=0;});}
bool phase_ok(MemoryPhase p){return p==MemoryPhase::menu||p==MemoryPhase::gameplay||p==MemoryPhase::transition||p==MemoryPhase::movie;}
ProbeCapacityComparison fail(const char* s){ProbeCapacityComparison r;r.reason=s;return r;}
void require(bool b,const char* why){if(!b)throw Error(why);}
bool matched_inventory(std::span<const ProbeSpec> a,std::span<const ProbeSpec> b){
    if(a.size()!=b.size())return false;
    for(std::size_t i=0;i<a.size();++i)
        if(a[i].kind!=b[i].kind||a[i].site!=b[i].site||
            (a[i].kind!=ProbeKind::arena&&a[i].capacity!=b[i].capacity))return false;
    return true;
}
}
ProbeCapacityComparison compare_sampled_probes(const MemoryScope& scope,const Sha256& raw_trial,
        const Sha256& baseline,const Sha256& trial,std::span<const ScopedPhaseReport> runs,std::span<const MemoryPhase> required){
    if(!nz(scope.source)||!nz(scope.configuration)||!nz(scope.hardware_profile)||scope.relative_xbe.empty()||
        !nz(raw_trial)||raw_trial==scope.source||!nz(baseline)||!nz(trial)||baseline==trial||
        runs.empty()||runs.size()>128||required.empty()||required.size()>4)return fail("Invalid comparison bounds or lineage");
    std::set<MemoryPhase> phases;for(auto p:required)if(!phase_ok(p)||!phases.insert(p).second)return fail("Invalid requested phases");
    std::set<Sha256> ids,hashes;std::optional<std::uint32_t> total;
    std::optional<std::vector<ProbeSpec>> inventories[2];
    struct Sample{MemoryPhase phase;bool trial;std::uint32_t minimum,rate;};
    std::vector<Sample> samples;
    ProbeCapacityComparison out;out.all_local_compatible=true;out.all_recorders_usable=true;
    for(auto& v:runs){
        auto& d=v.declaration;auto& r=v.report;auto& c=r.intended;auto variant=d.trial?1u:0u;
        if(!phases.contains(d.phase)||!d.local_phase_complete||!nz(d.run_id)||!ids.insert(d.run_id).second||
            !nz(r.report_hash)||!hashes.insert(r.report_hash).second||!r.mailbox_report||r.sequence!=1||
            c.run_id!=d.run_id||c.candidate!=(d.trial?trial:baseline)||c.scope.source!=(d.trial?raw_trial:scope.source)||
            c.scope.hardware_profile!=scope.hardware_profile||c.scope.relative_xbe!=scope.relative_xbe||!nz(c.scope.configuration)||
            c.probes.empty()||c.probes.size()>19||r.observations.size()!=c.probes.size())return fail("Unmatched or reused phase report");
        if(inventories[variant]&&*inventories[variant]!=c.probes)return fail("Variant probe inventory changed");
        inventories[variant]=c.probes;
        const MetricsSnapshot* metric=nullptr;
        for(std::size_t i=0;i<r.observations.size();++i){
            auto& row=r.observations[i];if(row.spec!=c.probes[i])return fail("Report inventory differs");
            if(row.acquisition!=ProbeAcquisition::publication||!row.generation){out.all_recorders_usable=false;continue;}
            if(row.spec.kind==ProbeKind::metrics){
                auto m=std::get_if<std::optional<MetricsSnapshot>>(&row.value);
                if(metric||!m||!*m)return fail("Invalid metrics publication");metric=&**m;
            }else if(row.spec.kind==ProbeKind::ledger){
                auto m=std::get_if<LedgerSnapshot>(&row.value);
                if(!m)return fail("Invalid ledger publication");
                if(!m->coherent||!m->usable)out.all_recorders_usable=false;
                if(m->usable&&(m->pool.failures||m->contiguous.failures))out.observed_failure=true;
            }else if(row.spec.kind==ProbeKind::device){
                auto m=std::get_if<DeviceSnapshot>(&row.value);
                if(!m)return fail("Invalid device publication");
                if(!m->coherent||!m->usable||m->pending||!m->result)out.all_recorders_usable=false;
                if(m->usable&&m->result&&(*m->result&0x80000000u))out.observed_failure=true;
            }else if(row.spec.kind==ProbeKind::surface){
                auto m=std::get_if<SurfaceLedgerSnapshot>(&row.value);
                if(!m||!m->coherent||!m->usable||m->pending)out.all_recorders_usable=false;
                if(m&&m->usable&&m->failures)out.observed_failure=true;
            }else if(row.spec.kind==ProbeKind::arena){
                auto m=std::get_if<ArenaPeak>(&row.value);
                if(!m||!m->coherent||!m->usable)out.all_recorders_usable=false;
            }
        }
        if(!metric||!metric->initialized||!metric->memory_valid||metric->samples<2||!metric->total_pages||
            metric->total_pages>65536||metric->free_pages>metric->total_pages||metric->minimum_free_pages>metric->free_pages||
            !metric->calls_per_second||!*metric->calls_per_second||*metric->calls_per_second>999)
            return fail("Missing valid sampled memory or call rate");
        if(total&&*total!=metric->total_pages)return fail("Reported physical RAM differs");
        total=metric->total_pages;out.all_local_compatible=out.all_local_compatible&&d.local_compatible;
        samples.push_back({d.phase,d.trial,metric->minimum_free_pages,*metric->calls_per_second});
    }
    if(!inventories[0]||!inventories[1]||!matched_inventory(*inventories[0],*inventories[1]))return fail("Unmatched probe inventories");
    out.total_pages=*total;out.conservative_gain_bytes=std::numeric_limits<std::int64_t>::max();
    out.conservative_rate_delta=std::numeric_limits<std::int64_t>::max();
    for(auto phase:required){
        ProbePhaseMetrics p;p.phase=phase;p.worst_trial_min_pages=p.worst_trial_rate=std::numeric_limits<std::uint32_t>::max();
        for(auto& s:samples)if(s.phase==phase){
            if(s.trial){++p.trial_runs;p.worst_trial_min_pages=std::min(p.worst_trial_min_pages,s.minimum);p.worst_trial_rate=std::min(p.worst_trial_rate,s.rate);}
            else{++p.baseline_runs;p.best_baseline_min_pages=std::max(p.best_baseline_min_pages,s.minimum);p.best_baseline_rate=std::max(p.best_baseline_rate,s.rate);}
        }
        if(p.baseline_runs<2||p.trial_runs<2)return fail("Need two distinct runs per variant and phase");
        p.conservative_gain_bytes=(std::int64_t(p.worst_trial_min_pages)-p.best_baseline_min_pages)*memory_page_bytes;
        p.conservative_rate_delta=std::int64_t(p.worst_trial_rate)-p.best_baseline_rate;
        out.conservative_gain_bytes=std::min(out.conservative_gain_bytes,p.conservative_gain_bytes);
        out.conservative_rate_delta=std::min(out.conservative_rate_delta,p.conservative_rate_delta);
        out.phases.push_back(p);
    }
    out.comparable=true;out.reason="Local sampled comparison only; phase coverage, runtime identity, physical reclamation and FPS unverified";
    return out;
}
ProbeCapacityComparison compare_capacity_probe_sessions(const std::filesystem::path& root,
        const std::filesystem::path& baseline_package,const std::filesystem::path& trial_package,
        const CombinedProbeRequest& baseline,const CombinedProbeRequest& trial,const Xbe& original,
        const MemorySession& before,const CapacityProbeReview& review,View base,View hardware,
        std::span<const ProbePhaseRun> runs,const Limits& limits,std::stop_token stop){
    require(!stop.stop_requested()&&!runs.empty()&&runs.size()<=128,"Invalid capacity session comparison");
    auto& scope=before.evidence().scope;
    require(baseline.scope==scope&&original.hash()==scope.source&&sha256(base)==scope.configuration&&sha256(hardware)==scope.hardware_profile,
        "Baseline capacity scope differs");
    // Independently regenerate the exact next raw capacity experiment.
    auto raw=std::visit([&](const auto& r)->Transaction{
        using T=std::decay_t<decltype(r)>;
        if constexpr(std::is_same_v<T,PoolReview>)return generate_pool_experiment(original,before,r,limits,stop).transaction;
        else return generate_arena_capacity_experiment(original,before,r,limits,stop).transaction;
    },review);
    Xbe modified(raw.image);auto trial_scope=scope;trial_scope.source=modified.hash();
    require(trial.scope==trial_scope&&baseline.metrics&&trial.metrics&&baseline.driver&&trial.driver,"Trial capacity scope or instrumentation differs");
    auto& bm=*baseline.metrics;auto& tm=*trial.metrics;auto& bd=*baseline.driver;auto& td=*trial.driver;
    require(bm.expected_record_hash==tm.expected_record_hash&&bm.calls==tm.calls&&bm.original_target==tm.original_target&&
        bd.reusable_run&&td.reusable_run&&bd.payload_hash==td.payload_hash&&bd.call_va==td.call_va&&bd.target==td.target&&
        bd.stride==td.stride&&bd.ticks==td.ticks&&bd.delay_calls==td.delay_calls&&bd.ini_name==td.ini_name,"Measurement policy differs");
    require(bool(baseline.ledger)==bool(trial.ledger)&&bool(baseline.arena)==bool(trial.arena)&&bool(baseline.device)==bool(trial.device)&&bool(baseline.surface)==bool(trial.surface),"Recorder families differ");
    if(baseline.ledger)require(baseline.ledger->payload_hash==trial.ledger->payload_hash,"Ledger payload differs");
    if(baseline.arena){
        auto& a=baseline.arena->review;auto& b=trial.arena->review;
        require(baseline.arena->payload_hash==trial.arena->payload_hash&&a.root_call==b.root_call&&a.pointer_slot==b.pointer_slot&&
            a.cursor_slot==b.cursor_slot&&a.limit_slot==b.limit_slot,"Arena measurement differs");
        if(std::holds_alternative<ArenaDependencyReview>(review)&&a.root_call==std::get<ArenaDependencyReview>(review).arena.root_call)
            require(a.capacity_bytes==before.evidence().original_bytes&&b.capacity_bytes==a.capacity_bytes-*before.next_cut(),"Arena trial capacity differs");
        else require(a.capacity_bytes==b.capacity_bytes,"Unrelated arena capacity differs");
    }
    if(baseline.device){
        auto& a=*baseline.device;auto& b=*trial.device;
        require(a.retained==b.retained&&a.payload_hash==b.payload_hash&&a.symbols.helper==b.symbols.helper&&a.symbols.symbols.size()==b.symbols.symbols.size(),"Device scan differs");
        for(std::size_t i=0;i<a.symbols.symbols.size();++i){
            auto& x=a.symbols.symbols[i];auto& y=b.symbols.symbols[i];
            require(x.va==y.va&&x.build==y.build&&x.library==y.library&&x.name==y.name,"Device symbol differs");
        }
    }
    if(baseline.surface){
        auto a=*baseline.surface;a.symbols.source=trial.scope.source;
        require(surface_request_identity(a)==surface_request_identity(*trial.surface),"Surface measurement policy differs");
    }
    auto paired=verify_capacity_probe_pair(baseline_package,trial_package,baseline,before,review,limits,stop);
    auto b=verify_combined_probes(baseline_package,baseline,limits,stop),t=verify_combined_probes(trial_package,trial,limits,stop);
    require(b.candidate==paired.baseline.candidate&&t.candidate==paired.trial.candidate&&t.experiment==paired.trial.experiment,
        "Exact matched capacity pair differs");
    require(b.candidate==before.baseline()&&b.candidate!=t.candidate&&b.driver==t.driver&&b.hook_count==t.hook_count&&
        b.locations.size()==t.locations.size(),"Paired diagnostic placement differs");
    for(std::size_t i=0;i<b.locations.size();++i){
        auto a=b.locations[i],v=t.locations[i];a.spec.capacity=v.spec.capacity;
        require(a==v,"Paired recorder location differs");
    }
    std::vector<ScopedPhaseReport> reports;std::set<Sha256> ids;
    for(auto& run:runs){
        require(!stop.stop_requested()&&ids.insert(run.run_id).second,"Cancelled or repeated session");
        auto r=run.trial?verify_collected_probe_session(root,trial_package,trial,modified,base,hardware,run.run_id,limits,stop):
            verify_collected_probe_session(root,baseline_package,baseline,original,base,hardware,run.run_id,limits,stop);
        reports.push_back({run,std::move(r)});
    }
    return compare_sampled_probes(scope,modified.hash(),b.candidate,t.candidate,reports,before.phases());
}
std::string probe_capacity_comparison_json(const ProbeCapacityComparison& r){
    std::ostringstream o;o<<"{\"schema\":\"xbetune-native-probe-capacity-comparison-v1\",\"comparable\":"<<(r.comparable?"true":"false")
        <<",\"all_recorders_usable\":"<<(r.all_recorders_usable?"true":"false")<<",\"local_compatible\":"<<(r.all_local_compatible?"true":"false")<<",\"observed_failure\":"<<(r.observed_failure?"true":"false")
        <<",\"physical_reclamation_verified\":false,\"fps_verified\":false,\"phase_verified\":false,\"patch_authorized\":false,\"reason\":"<<json_string(r.reason)
        <<",\"total_pages\":"<<r.total_pages<<",\"conservative_gain_bytes\":";
    if(r.comparable)o<<r.conservative_gain_bytes;else o<<"null";
    o<<",\"conservative_rate_delta\":";if(r.comparable)o<<r.conservative_rate_delta;else o<<"null";
    o<<",\"phases\":[";bool comma=false;
    for(auto& p:r.phases){
        if(comma)o<<',';comma=true;
        o<<"{\"phase\":"<<static_cast<unsigned>(p.phase)<<",\"baseline_runs\":"<<p.baseline_runs<<",\"trial_runs\":"<<p.trial_runs
         <<",\"best_baseline_min_pages\":"<<p.best_baseline_min_pages<<",\"worst_trial_min_pages\":"<<p.worst_trial_min_pages
         <<",\"best_baseline_rate\":"<<p.best_baseline_rate<<",\"worst_trial_rate\":"<<p.worst_trial_rate
         <<",\"conservative_gain_bytes\":"<<p.conservative_gain_bytes<<",\"conservative_rate_delta\":"<<p.conservative_rate_delta<<'}';
    }
    o<<"]}";return o.str();
}
}
