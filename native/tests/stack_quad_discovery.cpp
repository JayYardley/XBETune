#include "xbt/model/quad_discovery.hpp"
#include <algorithm>
#include <bit>
#include <iostream>
#include <stdexcept>
using namespace xbt::model;
unsigned checks=0;
void check(bool b,const char* s){++checks;if(!b)throw std::runtime_error(s);}
void word(std::vector<std::uint8_t>& b,std::uint32_t v){for(unsigned i=0;i<4;++i)b.push_back(static_cast<std::uint8_t>(v>>(8*i)));}
void layout(std::vector<DecodedSite>& s){std::uint32_t va=0x11001;for(auto& v:s){v.va=va;va+=static_cast<std::uint32_t>(v.bytes.size());}for(auto i:{2u,32u})if(s.size()>i&&s[i].bytes.size()==5&&s[i].bytes[0]==0xe8){s[i].bytes={0xe8};word(s[i].bytes,(i==2?0x12000:0x12100)-s[i].va-5);}}
std::vector<DecodedSite> fixture(bool wide,bool reverse,bool norm,bool center){
    std::vector<DecodedSite> s;auto add=[&](std::vector<std::uint8_t> b){s.push_back({0,std::move(b)});};auto push=[&](std::uint32_t v){std::vector<std::uint8_t> b{0x68};word(b,v);add(b);};
    add(wide?std::vector<std::uint8_t>{0x81,0xec,96,0,0,0}:std::vector<std::uint8_t>{0x83,0xec,96});push(0x104);add({0xe8,0,0,0,0});
    for(unsigned k=0;k<24;++k){auto n=reverse?23-k:k,i=n/6,j=n%6;float d=center?.5f:0.f;std::array<float,6> f{(i%2?640.f:0.f)-d,(i/2?480.f:0.f)-d,0,1,i%2?(norm?1.f:640.f):0.f,i/2?(norm?1.f:480.f):0.f};std::vector<std::uint8_t> b;
        if(wide){b={0xc7,0x84,0x24};word(b,n*4);}else if(n==0)b={0xc7,0x04,0x24};else b={0xc7,0x44,0x24,static_cast<std::uint8_t>(n*4)};word(b,std::bit_cast<std::uint32_t>(f[j]));add(b);}
    push(24);add({0x8d,0x44,0x24,4});add({0x50});push(4);push(6);add({0xe8,0,0,0,0});add(wide?std::vector<std::uint8_t>{0x81,0xc4,96,0,0,0}:std::vector<std::uint8_t>{0x83,0xc4,96});layout(s);return s;
}
int main(){try{
    for(bool wide:{false,true})for(bool reverse:{false,true})for(bool norm:{false,true})for(bool center:{false,true}){
        auto s=fixture(wide,reverse,norm,center);auto r=discover_quads(s,0x12000,0x12100);check(r.leads.size()==1&&!r.unresolved_draws,"discovery");auto q=r.leads.front();check(q.storage==QuadStorage::stack&&q.buffer==0&&q.sequence.size()==34,"stack identity");
        auto edits=plan_quad(q,{{0,0,640,480},{0,0,1280,720},{640,480},{1280,720},center?Convention::center_index:Convention::edge,norm?UvKind::normalized:UvKind::linear});check(edits.size()==24,"all fields");
        for(unsigned n=0;n<24;++n){auto i=n/6,j=n%6;auto d=center?.5f:0.f;std::array<float,6> expected{(i%2?1280.f:0.f)-d,(i/2?720.f:0.f)-d,0,1,i%2?(norm?1.f:1280.f):0.f,i/2?(norm?1.f:720.f):0.f};check(edits[n].original.destination==n*4,"offset");check(edits[n].original.immediate_offset==(wide?7:n?4:3),"encoding");check(std::bit_cast<float>(edits[n].replacement)==expected[j],"transformation");}
        auto refuse=[&](auto mutate){auto bad=s;mutate(bad);layout(bad);auto d=discover_quads(bad,0x12000,0x12100);check(d.leads.empty()&&d.unresolved_draws==1,"malformed stack group refused");};
        refuse([&](auto& b){b[0].bytes[2]=92;});refuse([&](auto& b){b[33].bytes[2]=100;});refuse([&](auto& b){b[28].bytes[3]=0;});refuse([&](auto& b){b[29].bytes[0]=0x51;});refuse([&](auto& b){b[4].bytes=b[3].bytes;});refuse([&](auto& b){b[4].bytes[2]=0x20;});refuse([&](auto& b){b[27].bytes[1]=28;});refuse([&](auto& b){b[30].bytes[1]=3;});refuse([&](auto& b){b[31].bytes[1]=5;});
    }
    auto s=fixture(false,false,true,false);s[4].bytes[3]=96;layout(s);check(discover_quads(s,0x12000,0x12100).leads.empty(),"out of range");s=fixture(false,false,true,false);s[4].bytes[3]=0xfc;layout(s);check(discover_quads(s,0x12000,0x12100).leads.empty(),"negative displacement");
    std::cout<<"stack quad discovery: "<<checks<<" checks passed\n";return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
