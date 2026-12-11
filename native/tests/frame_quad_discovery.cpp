#include "xbt/model/quad_discovery.hpp"
#include <bit>
#include <algorithm>
#include <iostream>
#include <stdexcept>
using namespace xbt::model;
unsigned checks=0;
void check(bool b,const char* s){++checks;if(!b)throw std::runtime_error(s);}
void word(std::vector<std::uint8_t>& b,std::uint32_t n){for(unsigned i=0;i<4;++i)b.push_back(static_cast<std::uint8_t>(n>>(8*i)));}
void layout(std::vector<DecodedSite>& s){std::uint32_t va=0x11000;for(auto& v:s){v.va=va;va+=static_cast<std::uint32_t>(v.bytes.size());}for(auto i:{4u,34u}){s[i].bytes={0xe8};word(s[i].bytes,(i==4?0x12000:0x12100)-s[i].va-5);}}
std::vector<DecodedSite> fixture(unsigned frame,int base,bool wide,bool rev,bool norm,bool center,bool alt){
    std::vector<DecodedSite> s;auto add=[&](std::vector<std::uint8_t> b){s.push_back({0,std::move(b)});};auto push=[&](unsigned v){std::vector<std::uint8_t> b{0x68};word(b,v);add(b);};
    add({0x55});add(alt?std::vector<std::uint8_t>{0x89,0xe5}:std::vector<std::uint8_t>{0x8b,0xec});
    if(frame<=127)add({0x83,0xec,static_cast<std::uint8_t>(frame)});else{std::vector<std::uint8_t> b{0x81,0xec};word(b,frame);add(b);}
    push(0x104);add({0xe8,0,0,0,0});
    for(unsigned k=0;k<24;++k){auto n=rev?23-k:k,i=n/6,j=n%6;float d=center?.5f:0.f;std::array<float,6> f{(i%2?640.f:0.f)-d,(i/2?480.f:0.f)-d,0,1,i%2?(norm?1.f:640.f):0.f,i/2?(norm?1.f:480.f):0.f};int disp=base+static_cast<int>(n*4);std::vector<std::uint8_t> b;
        if(wide||disp< -128){b={0xc7,0x85};word(b,static_cast<std::uint32_t>(disp));}else b={0xc7,0x45,static_cast<std::uint8_t>(disp)};word(b,std::bit_cast<std::uint32_t>(f[j]));add(b);}
    push(24);if(wide||base< -128){std::vector<std::uint8_t> b{0x8d,0x85};word(b,static_cast<std::uint32_t>(base));add(b);}else add({0x8d,0x45,static_cast<std::uint8_t>(base)});
    add({0x50});push(4);push(6);add({0xe8,0,0,0,0});add({0xc9});add({0xc3});layout(s);return s;
}
int main(){try{
    for(auto [frame,base]:std::array<std::pair<unsigned,int>,5>{{{96,-96},{124,-120},{256,-160},{512,-96},{4096,-4096}}})for(bool wide:{false,true})for(bool rev:{false,true})for(bool norm:{false,true})for(bool center:{false,true})for(bool alt:{false,true}){
        auto s=fixture(frame,base,wide,rev,norm,center,alt);auto r=discover_quads(s,0x12000,0x12100);check(r.leads.size()==1&&!r.unresolved_draws,"discovery");auto q=r.leads[0];check(q.storage==QuadStorage::frame&&q.frame_base==base&&q.frame_bytes==frame&&q.sequence.size()==37,"frame identity");
        auto edits=plan_quad(q,{{0,0,640,480},{0,0,1280,720},{640,480},{1280,720},center?Convention::center_index:Convention::edge,norm?UvKind::normalized:UvKind::linear});check(edits.size()==24,"all fields");
        for(unsigned n=0;n<24;++n){auto i=n/6,j=n%6;float d=center?.5f:0.f;std::array<float,6> f{(i%2?1280.f:0.f)-d,(i/2?720.f:0.f)-d,0,1,i%2?(norm?1.f:1280.f):0.f,i/2?(norm?1.f:720.f):0.f};check(edits[n].original.destination==4*n,"offset");check(edits[n].original.immediate_offset==(wide||base+int(4*n)<-128?6:3),"encoding");check(std::bit_cast<float>(edits[n].replacement)==f[j],"transformation");}
        auto refuse=[&](auto mutate){auto b=s;mutate(b);layout(b);auto d=discover_quads(b,0x12000,0x12100);check(d.leads.empty()&&d.unresolved_draws==1,"malformed frame refused");};
        refuse([](auto& b){b[0].bytes[0]=0x53;});refuse([](auto& b){b[1].bytes[1]=0;});refuse([](auto& b){b[2].bytes={0x83,0xec,92};});refuse([](auto& b){b[6].bytes=b[5].bytes;});refuse([](auto& b){b[30].bytes={0x8d,0x45,0xfc};});refuse([](auto& b){b[31].bytes={0x51};});refuse([](auto& b){b[35].bytes={0x90};});refuse([](auto& b){b[36].bytes={0xc2,4,0};});
    }
    for(auto [frame,base]:std::array<std::pair<unsigned,int>,6>{{{96,-100},{96,-92},{100,-97},{4097,-96},{96,0},{96,-2147483647}}}){auto s=fixture(frame,base,true,false,false,false,false);check(discover_quads(s,0x12000,0x12100).leads.empty(),"frame bounds");}
    std::cout<<"frame quad discovery: "<<checks<<" checks passed\n";return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
