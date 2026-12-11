#include "../runtime/probe_controller.h"
#include "../runtime/probe_mailbox.h"
#include "xbt/probe_report.hpp"
#include "fixture.hpp"
#include <algorithm>
#include <iostream>
using namespace xbt;
namespace {
void check(bool b,const char* why){if(!b)throw Error(why);}
template<class F>void rejects(F f){try{f();}catch(const Error&){return;}throw Error("Expected refusal");}
void put(Bytes& b,std::size_t at,std::uint32_t v){for(unsigned i=0;i<4;++i)b.at(at+i)=static_cast<std::uint8_t>(v>>(i*8));}
void seal(Bytes& b){std::uint32_t c=0xffffffffu;for(std::size_t i=0;i<b.size()-4;++i){c^=b[i];for(unsigned k=0;k<8;++k)c=(c>>1)^((0u-(c&1u))&0xedb88320u);}put(b,b.size()-4,~c);}
void suite(){
    constexpr unsigned MiB=1024*1024;
    Xbe x(xbt::test::fixture());auto b=xbt::test::fixture();b[0x3300]=9;Xbe y(b);
    std::array<ProbeSpec,3> specs{{{ProbeKind::ledger,0,0},{ProbeKind::arena,0x11006,32*MiB},{ProbeKind::device,0x11050,0}}};
    auto contract=make_probe_contract(x,y,Bytes{'i'},Bytes{'h'},"nested/default.xbe",sha256(Bytes{'p'}),sha256(Bytes{'r'}),specs);
    std::array<unsigned,1024> ledger{};std::array<unsigned,8> arena{};std::array<unsigned,20> device{};
    std::array<unsigned,XBT_MAILBOX_LEDGER_WORDS> lm{};std::array<unsigned,XBT_MAILBOX_ARENA_WORDS> am{};std::array<unsigned,XBT_MAILBOX_DEVICE_WORDS> dm{};
    std::array<xbt_controller_probe,3> probes{{{2,0,0,1029,lm.data()},{3,0x11006,32*MiB,13,am.data()},{4,0x11050,0,25,dm.data()}}};
    std::array<unsigned,XBT_CONTROLLER_MAX_WORDS> out{};
    xbt_probe_controller c{};
    check(xbt_controller_init(&c,probes.data(),3,contract.experiment.data(),contract.run_id.data()),"init");
    check(!xbt_controller_init(&c,probes.data(),3,contract.experiment.data(),contract.run_id.data()),"no reset");
    auto begin=[&](unsigned ticks){return xbt_controller_begin(&c,1,ticks,out.data(),static_cast<unsigned>(out.size()));};
    auto tick=[&]{return xbt_controller_tick(&c,0);};
    auto wire=[&]{auto p=reinterpret_cast<const std::uint8_t*>(out.data());return Bytes(p,p+c.output_words*4);};
    check(!xbt_controller_begin(&c,0,9,out.data(),static_cast<unsigned>(out.size()))&&!lm[1],"logging off");
    check(begin(6)&&!begin(6),"one active cycle");
    check(tick()==1&&tick()==1&&tick()==1,"request three");
    xbt_lifetime_ledger_publish(ledger.data(),14,0x12345678,MiB,lm.data(),1029);
    xbt_arena_highwater_publish(arena.data(),0x200000,0x200000+MiB,0x200000+32*MiB,32*MiB,am.data(),13);
    check(tick()==1&&tick()==1&&tick()==2,"inactive device deadline");
    auto first=decode_probe_report(wire(),contract);
    check(first.mailbox_report&&first.sequence==1&&first.observations[0].generation==1&&
        std::get<LedgerSnapshot>(first.observations[0].value).pool.live_requested==MiB,"ledger publication");
    check(first.observations[2].acquisition==ProbeAcquisition::unavailable&&first.observations[2].generation==0,"explicit missing");
    auto json=probe_report_json(first);check(json.find("not_published")!=std::string::npos&&json.find("writer_publication")!=std::string::npos,"provenance");
    check(dm[1]==1&&dm[2]==0,"pending preserved");
    std::array<unsigned,13> pp{1280,720,6,2,0x11,1,0,0,1,0x2a,0x40,60,1};
    xbt_device_record_publish(device.data(),0,pp.data(),0,dm.data(),25);
    check(begin(12),"second cycle");
    check(tick()==1&&tick()==1&&tick()==1,"discard old device generation");
    check(dm[1]==1&&dm[2]==1,"old not reused");
    xbt_lifetime_ledger_publish(ledger.data(),17,0x12345678,0,lm.data(),1029);
    xbt_arena_highwater_publish(arena.data(),0x200000,0x200000+2*MiB,0x200000+32*MiB,32*MiB,am.data(),13);
    check(tick()==1&&tick()==1&&tick()==1&&dm[1]==2,"fresh device request");
    xbt_device_record_publish(device.data(),1,nullptr,0,dm.data(),25);
    check(tick()==1&&tick()==1&&tick()==2,"all published");
    auto second=decode_probe_report(wire(),contract);
    check(second.sequence==2&&second.observations[2].generation==2&&
        std::get<DeviceSnapshot>(second.observations[2].value).result==0,"fresh device result");
    check(std::get<LedgerSnapshot>(second.observations[0].value).pool.live_count==0,"free accounted");
    auto bad=wire();put(bad,88+16,0);seal(bad);rejects([&]{decode_probe_report(bad,contract);});
    bad=wire();bad.back()^=1;rejects([&]{decode_probe_report(bad,contract);});
    check(begin(8)&&xbt_controller_tick(&c,1)==2,"explicit early finish");
    auto empty=decode_probe_report(wire(),contract);check(std::all_of(empty.observations.begin(),empty.observations.end(),[](auto& r){return r.acquisition==ProbeAcquisition::unavailable;}),"no stale values");
    auto duplicates=probes;duplicates[2].mailbox=duplicates[1].mailbox;xbt_probe_controller d{};
    check(!xbt_controller_init(&d,duplicates.data(),3,contract.experiment.data(),contract.run_id.data()),"aliased mailbox");
    c.sequence=0xffffffffu;check(!begin(8),"sequence exhausted");
    // Startup completion precedes all driver requests.
    std::array<unsigned,20> retained_state{};
    std::array<unsigned,25> retained_mailbox{};
    std::array<ProbeSpec,1> device_spec{{{ProbeKind::device,0x11050,0}}};
    auto retained_contract=make_probe_contract(x,y,Bytes{'i'},Bytes{'h'},"nested/default.xbe",sha256(Bytes{'d'}),sha256(Bytes{'s'}),device_spec);
    xbt_controller_probe retained_probe{4,0x11050,0,XBT_MAILBOX_RETAINED_DEVICE,retained_mailbox.data()};
    xbt_probe_controller rc{};
    check(xbt_controller_init(&rc,&retained_probe,1,retained_contract.experiment.data(),retained_contract.run_id.data()),"retained controller init");
    auto start=[&]{return xbt_controller_begin(&rc,1,4,out.data(),static_cast<unsigned>(out.size()));};
    auto read_report=[&]{return decode_probe_report(View(reinterpret_cast<const std::uint8_t*>(out.data()),rc.output_words*4),retained_contract);};
    auto event=[&](unsigned phase,const unsigned* params,unsigned result){xbt_device_record_retained(retained_state.data(),phase,params,result,retained_mailbox.data(),25);};
    event(0,pp.data(),0);
    check(start()&&xbt_controller_tick(&rc,0)==1,"pending retained call not completion");
    event(1,nullptr,0);
    check(xbt_controller_tick(&rc,0)==2,"completed startup cached");
    auto good=read_report();check(good.observations[0].generation==2&&std::get<DeviceSnapshot>(good.observations[0].value).completed==1,"retained completed request");
    check(start(),"next cycle");for(unsigned i=0;i<4;++i)xbt_controller_tick(&rc,0);
    check(read_report().observations[0].acquisition==ProbeAcquisition::unavailable,"old retained generation not fresh");
    event(0,pp.data(),0);event(1,nullptr,0x8007000e);event(0,pp.data(),0);event(1,nullptr,0);
    check(start()&&xbt_controller_tick(&rc,0)==2,"first failure retained");
    auto failure=read_report();check(std::get<DeviceSnapshot>(failure.observations[0].value).result==0x8007000e,"later success cannot hide failure");
    // Delayed collector sees completed call without any earlier tick.
    retained_state.fill(0);retained_mailbox.fill(0);rc={};
    event(0,pp.data(),0);event(1,nullptr,0);
    check(xbt_controller_init(&rc,&retained_probe,1,retained_contract.experiment.data(),retained_contract.run_id.data())&&start()&&xbt_controller_tick(&rc,0)==2,"late startup read");
    check(read_report().observations[0].generation==2,"pre-collector publication");
    auto changed=pp;changed[2]=5;event(0,changed.data(),0);
    check(start()&&xbt_controller_tick(&rc,0)==2&&!std::get<DeviceSnapshot>(read_report().observations[0].value).usable,"changed request fault");
    retained_state.fill(0);retained_mailbox.fill(0);rc={};
    event(0,pp.data(),0);retained_mailbox[0]=1;event(1,nullptr,0);retained_mailbox[0]=0;
    check(retained_mailbox[4]&&xbt_controller_init(&rc,&retained_probe,1,retained_contract.experiment.data(),retained_contract.run_id.data())&&start(),"lost publication setup");
    for(unsigned i=0;i<4;++i)xbt_controller_tick(&rc,0);
    check(read_report().observations[0].acquisition==ProbeAcquisition::unavailable,"lost publication unavailable");
    auto invalid=retained_probe;invalid.kind=3;invalid.capacity=32*MiB;rc={};
    check(!xbt_controller_init(&rc,&invalid,1,retained_contract.experiment.data(),retained_contract.run_id.data()),"retained flag only for devices");
}
}
int main(){try{suite();std::cout<<"native mailbox report controller passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
