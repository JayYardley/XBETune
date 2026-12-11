#include "xbt/device_export.hpp"
#include <array>
#include <iostream>
extern "C" void xbt_device_record(unsigned int*,unsigned int,const unsigned int*,unsigned int);
using namespace xbt;
namespace {
using State=std::array<unsigned int,20>;
View bytes(const State& a){return {reinterpret_cast<const std::uint8_t*>(a.data()),sizeof(a)};}
void check(bool v,const char* msg){if(!v)throw Error(msg);}
void suite(){
    State s{};const std::array<unsigned int,13> pp{1280,720,0x06,2,0x11,1,0,0,1,0x2a,0x40,60,1};
    auto decode=[](const State& a){return decode_device_record(bytes(a),bytes(a));};
    check(!decode(s).usable,"empty");
    xbt_device_record(s.data(),0,pp.data(),0);
    auto entered=decode(s);check(entered.usable&&entered.pending&&!entered.result&&entered.budget&&entered.budget->known_bytes==11059200,"entered");
    xbt_device_record(s.data(),1,nullptr,0x8007000eu);
    auto returned=decode(s);check(returned.usable&&!returned.pending&&returned.result==0x8007000eu&&returned.completed==1,"failure bits");
    xbt_device_record(s.data(),0,pp.data(),0);check(decode(s).pending&&!decode(s).result,"clear prior return");
    xbt_device_record(s.data(),1,nullptr,0);check(decode(s).result==0&&decode(s).completed==2,"success bits");
    auto bad=s;bad[2]=4;check(!decode(bad).usable,"invalid counts");
    check(!decode_device_record(bytes(s),bytes(bad)).coherent,"torn");
    bad=s;xbt_device_record(bad.data(),1,nullptr,0);check(!decode(bad).usable&&bad[1]==2,"orphan return");
    bad=s;xbt_device_record(bad.data(),0,pp.data(),0);xbt_device_record(bad.data(),0,pp.data(),0);check(bad[1]==2,"overlap");
    bad=s;bad[0]=1;xbt_device_record(bad.data(),0,pp.data(),0);check(bad[1]==1,"contention");
    check(classify_device_result(entered,true)==DeviceOutcome::pending,"pending classification");
    check(classify_device_result(returned,false)==DeviceOutcome::raw_return,"unreviewed result");
    check(classify_device_result(returned,true)==DeviceOutcome::reported_memory_failure,"reported memory error");
    check(classify_device_result(decode(s),true)==DeviceOutcome::returned_success,"returned success");
    auto invalid=returned;invalid.result=0x8876086cu;
    check(classify_device_result(invalid,true)==DeviceOutcome::reported_invalid_request,"invalid request");
    invalid.result=0x80004005u;check(classify_device_result(invalid,true)==DeviceOutcome::other_failure,"unknown failure");
    check(device_record_json(returned).find("\"effective_raster_verified\":false")!=std::string::npos,"no raster claim");
}
}
int main(){try{suite();std::cout<<"native device recorder passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
