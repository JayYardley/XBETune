#include "xbt/probe_report.hpp"
#include "../runtime/probe_report.h"
#include "fixture.hpp"
#include <algorithm>
#include <iostream>
using namespace xbt;
extern "C" void xbt_lifetime_ledger(unsigned int*,unsigned int,unsigned int,unsigned int);
extern "C" void xbt_arena_highwater(unsigned int*,unsigned int,unsigned int,unsigned int,unsigned int);
extern "C" void xbt_device_record(unsigned int*,unsigned int,const unsigned int*,unsigned int);
namespace {
void check(bool b,const char* why){if(!b)throw Error(why);}
template<class F>void rejects(F f){try{f();}catch(const Error&){return;}throw Error("Expected refusal");}
template<class T>const unsigned char* raw(const T& v){return reinterpret_cast<const unsigned char*>(v.data());}
void put(Bytes& b,std::size_t at,std::uint32_t v){for(unsigned i=0;i<4;++i)b.at(at+i)=static_cast<std::uint8_t>(v>>(8*i));}
void seal(Bytes& b){
    std::uint32_t c=0xffffffffu;for(std::size_t i=0;i<b.size()-4;++i){c^=b[i];for(unsigned k=0;k<8;++k)c=(c>>1)^((0u-(c&1u))&0xedb88320u);}
    put(b,b.size()-4,~c);
}
void suite(){
    constexpr unsigned MiB=1024*1024;
    Xbe x(xbt::test::fixture());auto b=xbt::test::fixture();b[0x3300]=9;Xbe y(b);
    std::array<ProbeSpec,4> specs{{{ProbeKind::metrics,0,0},{ProbeKind::ledger,0,0},{ProbeKind::arena,0x11006,32*MiB},{ProbeKind::device,0x11050,0}}};
    auto c=make_probe_contract(x,y,Bytes{'i'},Bytes{'h'},"nested/default.xbe",sha256(Bytes{'p'}),sha256(Bytes{'r'}),specs);
    std::array<unsigned,50> metrics{};metrics[0]=10;metrics[2]=1;metrics[6]=8;metrics[39]=1;metrics[40]=16384;metrics[41]=2048;metrics[42]=1024;metrics[43]=4;
    std::array<unsigned,1024> ledger{};xbt_lifetime_ledger(ledger.data(),14,0x12345678,MiB);
    std::array<unsigned,8> arena{};xbt_arena_highwater(arena.data(),0x200000,0x200000+24*MiB,0x200000+32*MiB,32*MiB);
    std::array<unsigned,20> device{};const std::array<unsigned,13> pp{1280,720,6,2,0x11,1,0,0,1,0x2a,0x40,60,1};
    xbt_device_record(device.data(),0,pp.data(),0);
    std::array<xbt_probe_input,4> rows{{{1,0,200,0,raw(metrics),raw(metrics)},{2,0,4096,0,raw(ledger),raw(ledger)},
        {3,0x11006,32,32*MiB,raw(arena),raw(arena)},{4,0x11050,80,0,raw(device),raw(device)}}};
    Bytes out(XBT_PROBE_MAX_BYTES);
    auto pack=[&]{auto n=xbt_probe_pack(out.data(),static_cast<unsigned>(out.size()),c.experiment.data(),c.run_id.data(),1,rows.data(),4);
        check(n>0,"guest pack");return Bytes(out.begin(),out.begin()+n);};
    auto wire=pack();auto report=decode_probe_report(wire,c);check(report.observations.size()==4&&report.sequence==1,"all probe states");
    check(std::get<std::optional<MetricsSnapshot>>(report.observations[0].value)->minimum_free_pages==1024,"metrics");
    check(std::get<LedgerSnapshot>(report.observations[1].value).pool.live_requested==MiB,"ledger");
    check(std::get<ArenaPeak>(report.observations[2].value).peak_bytes==24*MiB,"arena");
    check(std::get<DeviceSnapshot>(report.observations[3].value).pending,"device pending");
    auto json=probe_report_json(report);check(json.find("305419896")==std::string::npos&&json.find("\"patch_authorized\":false")!=std::string::npos,"no allocation pointer or authority");
    auto changed=arena;changed[3]+=1;rows[2].second=raw(changed);
    auto torn=decode_probe_report(pack(),c);check(!std::get<ArenaPeak>(torn.observations[2].value).usable&&std::get<LedgerSnapshot>(torn.observations[1].value).usable,"isolate torn probe");
    rows[2].second=raw(arena);
    auto bad=wire;bad.back()^=1;rejects([&]{decode_probe_report(bad,c);});
    bad=wire;put(bad,92,5);seal(bad);rejects([&]{decode_probe_report(bad,c);});
    bad=wire;bad.pop_back();rejects([&]{decode_probe_report(bad,c);});
    auto wrong=c;wrong.run_id[0]^=1;rejects([&]{decode_probe_report(wire,wrong);});
    wrong=c;wrong.probes[2].capacity-=4096;rejects([&]{decode_probe_report(wire,wrong);});
    wrong=c;wrong.probes[3].site+=1;rejects([&]{decode_probe_report(wire,wrong);});
    wrong=c;wrong.scope.relative_xbe="../default.xbe";rejects([&]{decode_probe_report(wire,wrong);});
    check(!xbt_probe_pack(out.data(),static_cast<unsigned>(wire.size()-1),c.experiment.data(),c.run_id.data(),1,rows.data(),4),"short buffer");
    auto duplicate=rows;duplicate[1]=duplicate[0];check(!xbt_probe_pack(out.data(),static_cast<unsigned>(out.size()),c.experiment.data(),c.run_id.data(),1,duplicate.data(),4),"duplicate row");
}
}
int main(){try{suite();std::cout<<"native unified probe report passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
