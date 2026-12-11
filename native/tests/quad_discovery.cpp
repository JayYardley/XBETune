#include "xbt/model/quad_discovery.hpp"
#include <bit>
#include <cmath>
#include <iostream>
#include <stdexcept>
using namespace xbt::model;
unsigned checks=0;
void check(bool b){++checks;if(!b)throw std::runtime_error("check failed");}
template<class F>void rejects(F f){++checks;try{f();}catch(const std::invalid_argument&){return;}throw std::runtime_error("expected rejection");}
void word(std::vector<std::uint8_t>& b,std::uint32_t v){for(unsigned i=0;i<4;++i)b.push_back(static_cast<std::uint8_t>(v>>(8*i)));}
std::vector<DecodedSite> fixture(bool normalized,bool center){std::vector<DecodedSite> s;std::uint32_t va=0x11001;auto add=[&](std::vector<std::uint8_t> b){s.push_back({va,b});va+=static_cast<std::uint32_t>(b.size());};auto push=[&](std::uint32_t v){std::vector<std::uint8_t> b{0x68};word(b,v);add(b);};auto call=[&](std::uint32_t t){std::vector<std::uint8_t>b{0xe8};word(b,t-va-5);add(b);};push(0x104);call(0x12000);float d=center?.5f:0.f;for(unsigned i=0;i<4;++i){float x=(i%2?640.f:0.f)-d,y=(i/2?480.f:0.f)-d;std::array<float,6> f{x,y,0,1,i%2?(normalized?1.f:640.f):0.f,i/2?(normalized?1.f:480.f):0.f};for(unsigned j=0;j<6;++j){std::vector<std::uint8_t>b{0xc7,5};word(b,0x13300+24*i+4*j);word(b,std::bit_cast<std::uint32_t>(f[j]));add(b);}}push(24);push(0x13300);push(4);push(6);call(0x12100);return s;}
void precision_cases(){
    auto q=discover_quads(fixture(true,false),0x12000,0x12100).leads.front();
    QuadReview r{{0,0,640,480},{8191,0,1,720},{640,480},{1280,720},Convention::edge,UvKind::normalized};
    for(auto index:{0u,12u})q.stores[index].bits=std::bit_cast<std::uint32_t>(320.f);
    for(auto index:{6u,18u})q.stores[index].bits=std::bit_cast<std::uint32_t>(std::nextafter(320.f,640.f));
    // Two distinct source X coordinates round to the same stored 8191.5f.
    rejects([&]{plan_quad(q,r);});
    for(auto index:{6u,18u})q.stores[index].bits=std::bit_cast<std::uint32_t>(640.f);
    auto retained=plan_quad(q,r);
    check(std::bit_cast<float>(retained[0].replacement)==8191.5f);
    check(std::bit_cast<float>(retained[6].replacement)==8192.f);

    q=discover_quads(fixture(false,false),0x12000,0x12100).leads.front();
    r={{0,0,640,480},{0,0,1280,720},{3,480},{1,720},Convention::edge,UvKind::linear};
    for(auto index:{4u,16u})q.stores[index].bits=0x3f400001;
    for(auto index:{10u,22u})q.stores[index].bits=0x3f400002;
    // Both source U values divided by three round to 0x3e800001.
    rejects([&]{plan_quad(q,r);});

    q=discover_quads(fixture(true,false),0x12000,0x12100).leads.front();
    r={{0,0,640,480},{0,0,1280,720},{640,480},{1280,720},Convention::edge,UvKind::normalized};
    q.sequence.front()=q.sequence.back();
    rejects([&]{plan_quad(q,r);});
}
int main(){try{precision_cases();for(bool norm:{false,true})for(bool center:{false,true}){auto s=fixture(norm,center);auto d=discover_quads(s,0x12000,0x12100);check(d.leads.size()==1&&d.unresolved_draws==0);auto q=d.leads.front();QuadReview r{{0,0,640,480},{0,0,1280,720},{640,480},{1280,720},center?Convention::center_index:Convention::edge,norm?UvKind::normalized:UvKind::linear};auto p=plan_quad(q,r);check(p.size()==24);for(unsigned i=0;i<4;++i){auto n=i*6;float off=center?.5f:0.f;check(std::bit_cast<float>(p[n].replacement)==(i%2?1280.f:0.f)-off);check(std::bit_cast<float>(p[n+1].replacement)==(i/2?720.f:0.f)-off);check(p[n+2].replacement==q.stores[n+2].bits&&p[n+3].replacement==q.stores[n+3].bits);check(std::bit_cast<float>(p[n+4].replacement)==(i%2?(norm?1.f:1280.f):0.f));check(std::bit_cast<float>(p[n+5].replacement)==(i/2?(norm?1.f:720.f):0.f));}auto bad=q;bad.stores[18].bits=0;rejects([&]{plan_quad(bad,r);});bad=q;bad.stores[3].bits=0;rejects([&]{plan_quad(bad,r);});bad=q;bad.stores[0].bits=0x7fc00000;rejects([&]{plan_quad(bad,r);});auto broken=s;broken[3].bytes=broken[2].bytes;check(discover_quads(broken,0x12000,0x12100).unresolved_draws==1);broken=s;broken[29].bytes[1]=5;check(discover_quads(broken,0x12000,0x12100).leads.empty());broken=s;broken[5].va++;rejects([&]{discover_quads(broken,0x12000,0x12100);});check(discover_quads(s,0x12010,0x12100).unresolved_draws==1);}
std::cout<<"quad discovery: "<<checks<<" checks passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
