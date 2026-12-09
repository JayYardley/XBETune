#include "../runtime/surface_ledger.h"
#include "../runtime/probe_controller.h"
#include "xbt/probe_report.hpp"
#include "fixture.hpp"
#include <iostream>
using namespace xbt;
namespace {
void check(bool b,const char* why){if(!b)throw Error(why);}
template<class T>View bytes(const T& a){return {reinterpret_cast<const std::uint8_t*>(a.data()),sizeof(a)};}
void suite(){
    std::array<unsigned,XBT_SURFACE_WORDS> state{};
    std::array<unsigned,XBT_SURFACE_MAILBOX_WORDS> mailbox{};
    auto event=[&](unsigned kind,unsigned site=0,unsigned object=0,unsigned n=0,unsigned result=0){
        xbt_surface_ledger_publish(state.data(),kind,site,object,n,result,mailbox.data(),XBT_SURFACE_MAILBOX_WORDS);
    };
    auto decode=[&]{return decode_surface_ledger(bytes(state),bytes(state));};
    check(!decode().usable,"empty not evidence");
    event(1,0x11001,0,3686400);check(decode().pending&&!decode().usable,"pending create");
    event(2,0x11001,0x200000);event(1,0x11002);event(2,0x11002,0x300000);
    auto peak=decode();
    check(peak.live_sites.size()==2&&peak.live_sites[0].creation_site==0x11001&&peak.live_sites[0].known_live_bytes==3686400&&peak.live_sites[1].unknown_live_objects==1,"per-site live usage");
    check(peak.usable&&peak.live_count==2&&peak.known_live_bytes==3686400&&peak.unknown_live==1,"known and unknown simultaneous resources");
    event(3,0x11003,0x200000);event(4,0x11003,0x200000,0,1);
    check(decode().live_count==2&&decode().final_releases==0,"nonfinal release retains object");
    event(3,0x11003,0x200000);event(4,0x11003,0x200000);
    auto freed=decode();check(freed.usable&&freed.live_count==1&&freed.known_live_bytes==0&&freed.known_peak_bytes==3686400&&surface_ledger_progress(peak,freed),"final release removes nominal bytes");
    event(1,0x11001,0,1024);event(2,0x11001,0x200000);
    check(decode().live_count==2,"pointer reuse after final release");
    event(1,0x11001,0,1024);event(2,0x11001,0,0,0x8007000eu);
    check(decode().failures==1,"allocation failure");
    auto corrupted=state;corrupted[12]++;check(!decode_surface_ledger(bytes(corrupted),bytes(corrupted)).usable,"reconstructed totals");
    // Writer-owned publication after startup, at explicitly reviewed tick.
    Xbe x(xbt::test::fixture());std::array<ProbeSpec,1> specs{{{ProbeKind::surface,0,0}}};
    auto contract=make_probe_contract(x,x,Bytes{'i'},Bytes{'h'},"default.xbe",sha256(Bytes{'e'}),sha256(Bytes{'r'}),specs);
    xbt_controller_probe probe{5,0,0,XBT_SURFACE_MAILBOX_WORDS,mailbox.data()};
    xbt_probe_controller controller{};std::array<unsigned,XBT_CONTROLLER_MAX_WORDS> output{};
    check(xbt_controller_init(&controller,&probe,1,contract.experiment.data(),contract.run_id.data()),"surface controller");
    check(xbt_controller_begin(&controller,1,4,output.data(),static_cast<unsigned>(output.size()))&&xbt_controller_tick(&controller,0)==1,"request");
    event(0);check(xbt_controller_tick(&controller,0)==2,"passive tick publishes after startup");
    auto report=decode_probe_report(bytes(output).first(controller.output_words*4),contract);
    auto snapshot=std::get<SurfaceLedgerSnapshot>(report.observations[0].value);
    check(snapshot.usable&&snapshot.failures==1&&snapshot.live_count==2&&report.observations[0].generation==1,"surface XBR2");
    auto detailed=probe_report_details_json(report);check(detailed.find("\"live_sites\"")!=std::string::npos&&detailed.find("\"site_peaks_available\":false")!=std::string::npos,"detailed site totals");
    auto json=probe_report_json(report);check(json.find("\"live_sites\"")==std::string::npos,"canonical report unchanged");check(json.find("known_peak_nominal_bytes")!=std::string::npos&&json.find("2097152")==std::string::npos,"private pointers omitted");
    event(5,0x11005);check(!decode().usable&&decode().faults==4,"boundary invalidates");
    state.fill(0);mailbox.fill(0);event(6,1);check(!state[1],"initial device before activity");
    event(1,1,0,1024);event(2,1,0x200000);event(6,1);check(state[1]==4,"later creation invalidates");
    state.fill(0);mailbox.fill(0);event(3,1,0x200000);check(!decode().usable&&decode().faults==8,"unknown release");
    state.fill(0);mailbox.fill(0);event(1,1,0,1024);event(1,2,0,1024);check(decode().faults==2,"overlapping operation");
    state.fill(0);mailbox.fill(0);event(1,1,0,1024);event(2,1,1);event(1,1,0,1024);event(2,1,1);check(decode().faults==8,"duplicate live identity");
    state.fill(0);mailbox.fill(0);for(unsigned i=1;i<=48;++i){event(1,1,0,1024);event(2,1,i);}
    check(decode().usable&&decode().live_count==48,"bounded slots");
    event(1,1,0,1024);event(2,1,49);check(decode().faults==16,"capacity overflow refuses");
}
}
int main(){try{suite();std::cout<<"native surface ledger passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
