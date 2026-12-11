#include "xbt/model/coordinate_plan.hpp"
#include <bit>
#include <cmath>
#include <iostream>
#include <limits>
#include <numbers>
#include <string>
#include <stdexcept>
using namespace xbt::model;
unsigned checks=0;
void check(bool b){++checks;if(!b)throw std::runtime_error("check "+std::to_string(checks));}
void close(float a,double b){check(std::abs(double(a)-b)<1e-4);}
template<class F> void rejects(F f){try{f();}catch(const std::invalid_argument&){++checks;return;}throw std::runtime_error("expected refusal");}
CoordinateGroup point(CoordinateKind kind,float x,float y,std::uint32_t va=0x11000){
    CoordinateGroup g{};g.kind=kind;g.source={{640,480},4./3};g.target={{1280,720},16./9};g.source_viewport={0,0,640,480};g.target_viewport={0,0,1280,720};g.source_texture={640,480};g.target_texture={1280,720};g.anchor={1,1};g.sites={{va,float_instruction(0x68,x)},{va+5,float_instruction(0xb8,y)}};return g;
}
CoordinatePlan plan(CoordinateGroup g){return plan_coordinates(std::span(&g,1));}
int main(){
    auto a=point(CoordinateKind::viewport_point,320,240);auto p=plan(a);check(p.changes==2&&p.sites.size()==2);close(decode_float(p.sites[0].after),640);close(decode_float(p.sites[1].after),360);check(p.sites[1].after[0]==0xb8);
    a=point(CoordinateKind::viewport_point,0,0);a.convention=Convention::center_index;p=plan(a);close(decode_float(p.sites[0].after),.5);close(decode_float(p.sites[1].after),.25);
    a=point(CoordinateKind::hud_point,600,440);p=plan(a);close(decode_float(p.sites[0].after),1220);close(decode_float(p.sites[1].after),660);
    a=point(CoordinateKind::linear_texel,640,480);p=plan(a);close(decode_float(p.sites[0].after),1280);close(decode_float(p.sites[1].after),720);
    a=point(CoordinateKind::reciprocal_texel,1.f/640,1.f/480);p=plan(a);check(decode_float(p.sites[0].after)==1.f/1280&&decode_float(p.sites[1].after)==1.f/720);
    auto bad=a;bad.sites[0].expected=float_instruction(0x68,1.f/641);rejects([&]{plan(bad);});
    a=point(CoordinateKind::normalized_uv,-0.f,.75f);p=plan(a);check(!p.changes&&p.sites[0].before==p.sites[0].after&&p.sites[1].before==p.sites[1].after);
    a=point(CoordinateKind::horizontal_fov,float(std::numbers::pi/2),0);a.sites.pop_back();p=plan(a);close(decode_float(p.sites[0].after),2*std::atan(4./3));
    a.kind=CoordinateKind::vertical_fov;p=plan(a);check(!p.changes);
    // The widened result is below pi in double precision, but its closest
    // float is above pi. Refuse the invalid encoded projection angle.
    bad=point(CoordinateKind::horizontal_fov,std::nextafter(float(std::numbers::pi),0.f),0);
    bad.sites.pop_back();bad.source={{1,1},1./16};bad.target={{1,1},16.};
    bad.source_viewport=bad.target_viewport={0,0,1,1};
    rejects([&]{plan(bad);});
    // A nearby supported angle still produces a finite in-domain float.
    bad.sites[0].expected=float_instruction(0x68,3.f);p=plan(bad);
    check(decode_float(p.sites[0].after)>3.f&&double(decode_float(p.sites[0].after))<std::numbers::pi);
    a=point(CoordinateKind::viewport_point,100,200);a.source_viewport={320,0,320,480};a.target_viewport={640,0,640,720};p=plan(a);close(decode_float(p.sites[0].after),200);close(decode_float(p.sites[1].after),300);
    for(unsigned i=0;i<200;++i){a=point(CoordinateKind::viewport_point,float(i),float(i+1));p=plan(a);close(decode_float(p.sites[0].after),2.*i);close(decode_float(p.sites[1].after),1.5*(i+1));}
    bad=a;bad.sites.pop_back();rejects([&]{plan(bad);});bad=a;bad.sites[1].va=bad.sites[0].va+4;rejects([&]{plan(bad);});bad=a;bad.sites[0].va=0xffffffff;rejects([&]{plan(bad);});
    bad=a;bad.sites[0].expected[0]=0xbc;rejects([&]{plan(bad);});bad=a;bad.sites[0].expected={0x68,0,0,0x80,0x7f};rejects([&]{plan(bad);});bad=a;bad.sites[0].expected={0x68,1,0,0,0};rejects([&]{plan(bad);});
    bad=a;bad.target_viewport.w=1281;rejects([&]{plan(bad);});bad=a;bad.kind=CoordinateKind(255);rejects([&]{plan(bad);});bad=a;bad.convention=Convention(255);rejects([&]{plan(bad);});
    bad=point(CoordinateKind::hud_point,1,2);bad.anchor={2,0};rejects([&]{plan(bad);});bad=point(CoordinateKind::linear_texel,1,2);bad.target_texture={0,0};rejects([&]{plan(bad);});
    bad=point(CoordinateKind::horizontal_fov,0,0);bad.sites.pop_back();rejects([&]{plan(bad);});
    std::array<CoordinateGroup,2> both{a,a};rejects([&]{plan_coordinates(both);});both[1]=point(CoordinateKind::normalized_uv,0,1,0x12000);p=plan_coordinates(both);check(p.sites.size()==4&&p.changes==2&&p.sites[2].group==1);
    rejects([&]{plan_coordinates({});});std::vector<CoordinateGroup> many(129,a);rejects([&]{plan_coordinates(many);});
    std::cout<<checks<<" coordinate checks passed\n";
}
