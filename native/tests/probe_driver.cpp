#include "../runtime/probe_driver.h"
#include "../runtime/probe_mailbox.h"
#include "xbt/probe_report.hpp"
#include "fixture.hpp"
#include <iostream>
#include <algorithm>
using namespace xbt;
namespace {
void check(bool b,const char* why){if(!b)throw Error(why);}
void suite(){
    Xbe x(xbt::test::fixture());
    std::array<ProbeSpec,1> specs{{{ProbeKind::arena,0x11006,32u*1024*1024}}};
    auto c=make_probe_contract(x,x,Bytes{'i'},Bytes{'h'},"default.xbe",sha256(Bytes{'e'}),sha256(Bytes{'r'}),specs);
    std::array<unsigned,8> arena{};std::array<unsigned,13> mailbox{};
    xbt_driver_state s{};xbt_driver_config cfg{};cfg.stride=2;cfg.ticks=4;cfg.count=1;
    std::copy(c.experiment.begin(),c.experiment.end(),cfg.experiment);
    std::copy(c.run_id.begin(),c.run_id.end(),cfg.run);
    cfg.probes[0]={3,0x11006,32u*1024*1024,13,mailbox.data()};
    std::array<unsigned,XBT_CONTROLLER_MAX_WORDS> out{};
    xbt_probe_drive(&s,&cfg,out.data());check(!s.status&&!mailbox[1],"default off");
    cfg.enabled=1;s.gate=1;xbt_probe_drive(&s,&cfg,out.data());check(!s.status,"busy gate");s.gate=0;
    xbt_probe_drive(&s,&cfg,out.data());check(s.status==1&&mailbox[1]==1,"first request");
    xbt_arena_highwater_publish(arena.data(),0x200000,0x300000,0x2200000,32u*1024*1024,mailbox.data(),13);
    xbt_probe_drive(&s,&cfg,out.data());check(s.status==1,"stride");
    xbt_probe_drive(&s,&cfg,out.data());check(s.status==2,"report ready");
    auto report=decode_probe_report(View(reinterpret_cast<const std::uint8_t*>(out.data()),s.controller.output_words*4),c);
    check(report.sequence==1&&std::get<ArenaPeak>(report.observations[0].value).peak_bytes==1024*1024,"writer report");
    auto saved=out;for(unsigned i=0;i<20;++i)xbt_probe_drive(&s,&cfg,out.data());
    check(saved==out&&s.status==2&&mailbox[1]==1,"immutable one shot");
    xbt_driver_state bad{};cfg.stride=0;xbt_probe_drive(&bad,&cfg,out.data());check(bad.status==3,"invalid stride");
    xbt_driver_state idle{};std::array<unsigned,13> im{};cfg.stride=1;cfg.ticks=2;cfg.probes[0].mailbox=im.data();
    xbt_probe_drive(&idle,&cfg,out.data());xbt_probe_drive(&idle,&cfg,out.data());check(idle.status==2,"bounded inactive");
    auto r=decode_probe_report(View(reinterpret_cast<const std::uint8_t*>(out.data()),idle.controller.output_words*4),c);
    check(r.observations[0].acquisition==ProbeAcquisition::unavailable,"missing publication");
    xbt_driver_state delayed{};std::array<unsigned,13> dm{};cfg.probes[0].mailbox=dm.data();cfg.ticks=(120u<<16)|2u;
    for(unsigned i=0;i<120;++i){xbt_probe_drive(&delayed,&cfg,out.data());check(!delayed.status&&!dm[1],"no startup publication");}
    xbt_probe_drive(&delayed,&cfg,out.data());check(delayed.status==1&&dm[1]==1,"begin after delay");
    xbt_probe_drive(&delayed,&cfg,out.data());check(delayed.status==2,"bounded delayed collection");
    xbt_driver_state excessive{};cfg.ticks=(60001u<<16)|2u;xbt_probe_drive(&excessive,&cfg,out.data());check(excessive.status==3,"excessive delay refused");
}
}
int main(){try{suite();std::cout<<"native one-shot probe driver passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
