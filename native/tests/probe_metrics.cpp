#include "../runtime/probe_metrics.h"
#include "../runtime/probe_controller.h"
#include "../runtime/probe_mailbox.h"
#include "xbt/probe_report.hpp"
#include "fixture.hpp"
#include <iostream>
using namespace xbt;
namespace {
void check(bool b,const char* why){if(!b)throw Error(why);}
unsigned long long now;
unsigned free_pages,level,queries;
unsigned long long XBT_METRICCALL clock(){return now;}
unsigned char XBT_METRICCALL irql(){return static_cast<unsigned char>(level);}
unsigned XBT_METRICCALL query(xbt_metric_stats* m){++queries;m->total=16384;m->available=free_pages;m->committed=12000;m->reserved=14000;m->cache=100;m->pool=200;m->stack=20;m->image=300;return 0;}
void suite(){
    Xbe x(xbt::test::fixture());std::array<ProbeSpec,1> specs{{{ProbeKind::metrics,0,0}}};
    auto c=make_probe_contract(x,x,Bytes{'i'},Bytes{'h'},"default.xbe",sha256(Bytes{'e'}),sha256(Bytes{'r'}),specs);
    std::array<unsigned,105> state{};std::array<unsigned,XBT_CONTROLLER_MAX_WORDS> out{};
    xbt_probe_controller ctrl{};xbt_controller_probe p{1,0,0,55,state.data()+50};
    check(xbt_controller_init(&ctrl,&p,1,c.experiment.data(),c.run_id.data()),"metrics controller init");
    check(xbt_controller_begin(&ctrl,1,4096,out.data(),static_cast<unsigned>(out.size())),"begin");
    check(xbt_controller_tick(&ctrl,0)==1,"request");
    now=0;free_pages=2048;level=0;queries=0;
    auto sample=[&]{++state[0];state[1]=1;auto v=xbt_metrics_tick_publish(state.data(),clock,query,irql);state[1]=0;return v;};
    check(sample()==1&&queries==1&&state[52]==0,"initial sample no early publication");
    for(unsigned i=1;i<=60;++i){now=static_cast<unsigned long long>(i)*10000000/60;free_pages=1024;sample();}
    check(xbt_controller_tick(&ctrl,0)==2,"ready");
    auto r=decode_probe_report(View(reinterpret_cast<const std::uint8_t*>(out.data()),ctrl.output_words*4),c);
    auto m=std::get<std::optional<MetricsSnapshot>>(r.observations[0].value);
    check(m&&m->memory_valid&&m->total_pages==16384&&m->free_pages==1024&&m->minimum_free_pages==1024&&
        m->calls_per_second==60&&m->entries==61&&m->samples==2,"sampled pages and call rate");
    check(m->categories&&m->categories->pool_pages==200&&m->categories->image_pages==300&&m->interval_history_ms[23]==16,"detailed telemetry");
    check(probe_report_details_json(r).find("\"pool\":200")!=std::string::npos&&probe_report_json(r).find("memory_categories_pages")==std::string::npos,"expanded view retains legacy archive");
    check(r.observations[0].acquisition==ProbeAcquisition::publication&&r.observations[0].generation==1,"publication provenance");
    check(xbt_controller_begin(&ctrl,1,4096,out.data(),static_cast<unsigned>(out.size())),"second cycle");
    xbt_controller_tick(&ctrl,0);level=2;now+=10000000;sample();
    check(queries==2&&xbt_controller_tick(&ctrl,0)==2,"nonpassive timing only");
    auto next=decode_probe_report(View(reinterpret_cast<const std::uint8_t*>(out.data()),ctrl.output_words*4),c);
    auto n=std::get<std::optional<MetricsSnapshot>>(next.observations[0].value);
    check(n&&!n->memory_valid&&!n->categories&&next.observations[0].generation==2,"no stale free memory");
}
}
int main(){try{suite();std::cout<<"native metrics mailbox passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
