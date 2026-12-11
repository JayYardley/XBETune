// Intended for native/tests with the Suite's real fixture.hpp and xbt_core.
#include "xbt/coordinate_experiment.hpp"
#include "fixture.hpp"
#include <algorithm>
#include <iostream>
using namespace xbt;
namespace {
void check(bool b,const char* why){if(!b)throw Error(why);}
template<class F>void rejects(F f){try{f();}catch(const Error&){return;}throw Error("Expected refusal");}
void suite(){
    auto b=test::fixture();b[0x1000]=0x90;
    using namespace model;
    auto xinst=float_instruction(0x68,320.f),yinst=float_instruction(0xb8,240.f);
    auto uinst=float_instruction(0xb9,.25f),vinst=float_instruction(0xba,.75f);
    std::copy(xinst.begin(),xinst.end(),b.begin()+0x1001);
    std::copy(yinst.begin(),yinst.end(),b.begin()+0x1006);
    std::copy(uinst.begin(),uinst.end(),b.begin()+0x100b);
    std::copy(vinst.begin(),vinst.end(),b.begin()+0x1010);
    b[0x1015]=0x83;b[0x1016]=0xc4;b[0x1017]=4;b[0x1018]=0xc3;
    Xbe x(b);Bytes config{'i'},hardware{'h'};CoordinateExperimentReview r;
    r.scope={x.hash(),sha256(hardware),sha256(config),"default.xbe"};
    r.role_reviewed=r.consumer_closure_reviewed=r.mode_coverage_reviewed=r.conventions_reviewed=r.projection_input_reviewed=true;
    CoordinateGroup g;g.kind=CoordinateKind::viewport_point;g.source={{640,480},4./3};g.target={{1280,720},16./9};g.source_viewport={0,0,640,480};g.target_viewport={0,0,1280,720};g.sites={{0x11001,xinst},{0x11006,yinst}};
    CoordinateGroup uv;uv.kind=CoordinateKind::normalized_uv;uv.sites={{0x1100b,uinst},{0x11010,vinst}};r.groups={g,uv};
    auto p=generate_coordinate_experiment(x,r,config,hardware);Xbe y(p.transaction.image);
    check(p.coordinates.changes==2&&p.coordinates.sites.size()==4,"typed edit inventory");
    check(u32(*y.read(0x11001,5),1)==u32(float_instruction(0x68,640.f),1)&&u32(*y.read(0x11006,5),1)==u32(float_instruction(0xb8,360.f),1),"coordinate readback");
    check(u32(*y.read(0x1100b,5),1)==u32(uinst,1)&&u32(*y.read(0x11010,5),1)==u32(vinst,1),"unchanged UV readback");
    check(restore(y.bytes(),p.transaction)==b,"exact rollback");
    check(Bytes(x.bytes().begin(),x.bytes().end())==b,"original image preserved");
    const auto original_analysis=analyze(x),candidate_analysis=analyze(y);
    check(original_analysis.instructions==candidate_analysis.instructions&&
        original_analysis.references==candidate_analysis.references&&
        original_analysis.functions==candidate_analysis.functions&&
        original_analysis.issues==candidate_analysis.issues,"independent candidate topology");
    check(generate_coordinate_experiment(x,r,config,hardware).plan==p.plan,"repeatable plan");
    auto sibling=r;sibling.scope.relative_xbe="nested/default.xbe";
    auto member=generate_coordinate_experiment(x,sibling,config,hardware);
    check(member.plan!=p.plan&&member.transaction.image==p.transaction.image,
        "identical bytes at distinct paths retain distinct plans");
    const Bytes changed_config{'n'},changed_hardware{'p'};
    sibling=r;sibling.scope.configuration=sha256(changed_config);
    check(generate_coordinate_experiment(x,sibling,changed_config,hardware).plan!=p.plan,
        "new configuration has distinct plan");
    sibling=r;sibling.scope.hardware_profile=sha256(changed_hardware);
    check(generate_coordinate_experiment(x,sibling,config,changed_hardware).plan!=p.plan,
        "new hardware declaration has distinct plan");
    auto bad=r;bad.scope.source[0]^=1;rejects([&]{generate_coordinate_experiment(x,bad,config,hardware);});
    for(auto required:{&CoordinateExperimentReview::role_reviewed,
            &CoordinateExperimentReview::consumer_closure_reviewed,
            &CoordinateExperimentReview::mode_coverage_reviewed,
            &CoordinateExperimentReview::conventions_reviewed,
            &CoordinateExperimentReview::projection_input_reviewed}){
        bad=r;bad.*required=false;
        rejects([&]{generate_coordinate_experiment(x,bad,config,hardware);});
    }
    bad=r;bad.groups[1].sites[0].expected=float_instruction(0xb9,.5f);rejects([&]{generate_coordinate_experiment(x,bad,config,hardware);});
    bad=r;bad.groups={uv};rejects([&]{generate_coordinate_experiment(x,bad,config,hardware);});
    rejects([&]{generate_coordinate_experiment(x,r,Bytes{'x'},hardware);});
    rejects([&]{generate_coordinate_experiment(x,r,config,Bytes{'x'});});
    for(const auto* path:{"/default.xbe","../default.xbe","dir//default.xbe",
            "Default.xbe","dir\\default.xbe","c:/default.xbe","default.exe"}){
        bad=r;bad.scope.relative_xbe=path;
        rejects([&]{generate_coordinate_experiment(x,bad,config,hardware);});
    }
    // A matching hash for a missing or oversized declaration does not make
    // that declaration acceptable evidence.
    for(const auto& invalid:std::vector<Bytes>{Bytes{},Bytes(256u*1024u+1,'c')}){
        bad=r;bad.scope.configuration=sha256(invalid);
        rejects([&]{generate_coordinate_experiment(x,bad,invalid,hardware);});
    }
    for(const auto& invalid:std::vector<Bytes>{Bytes{},Bytes(65537,'h')}){
        bad=r;bad.scope.hardware_profile=sha256(invalid);
        rejects([&]{generate_coordinate_experiment(x,bad,config,invalid);});
    }
    Limits limited;limited.instructions=2;
    rejects([&]{generate_coordinate_experiment(x,r,config,hardware,limited);});
    // Alternate entry into an unchanged member still breaks a reviewed
    // atomic coordinate group; unchanged operands are not exempt.
    auto alternate=b;alternate[0x1018]=0xeb;alternate[0x1019]=0xf1;
    Xbe branch(alternate);bad=r;bad.scope.source=branch.hash();
    rejects([&]{generate_coordinate_experiment(branch,bad,config,hardware);});
    auto unknown=b;unknown[0x1018]=0xff;unknown[0x1019]=0xd0;unknown[0x101a]=0xc3;
    Xbe indirect(unknown);bad=r;bad.scope.source=indirect.hash();
    rejects([&]{generate_coordinate_experiment(indirect,bad,config,hardware);});
    // Known kernel imports remain eligible under the core transaction gate.
    auto kernel=b;kernel[0x1018]=0xff;kernel[0x1019]=0x15;
    test::put(kernel,0x101a,0x12000);kernel[0x101e]=0xc3;
    Xbe imported(kernel);bad=r;bad.scope.source=imported.hash();
    auto imported_plan=generate_coordinate_experiment(imported,bad,config,hardware);
    check(restore(imported_plan.transaction.image,imported_plan.transaction)==kernel,
        "known import transaction rollback");
    auto tampered=p.transaction.image;tampered[0x1002]^=1;
    rejects([&]{restore(tampered,p.transaction);});
    std::stop_source stop;stop.request_stop();rejects([&]{generate_coordinate_experiment(x,r,config,hardware,{},stop.get_token());});
}
}
int main(){try{suite();std::cout<<"native coordinate experiment passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
