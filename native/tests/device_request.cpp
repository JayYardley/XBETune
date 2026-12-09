#include "xbt/device_request.hpp"
#include "fixture.hpp"
#include <algorithm>
#include <iostream>
using namespace xbt;
namespace {
void check(bool b,const char* why){if(!b)throw Error(why);}
const std::array<std::uint32_t,13> vals{640,480,0x06,2,0x11,1,0,0,1,0x2a,0x40,60,1};
Bytes image(bool stack,bool partial=false,bool duplicate=false){
    auto b=xbt::test::fixture();Bytes c{0x90};
    auto word=[&](std::uint32_t n){for(unsigned i=0;i<4;++i)c.push_back(static_cast<std::uint8_t>(n>>(8*i)));};
    auto write=[&](unsigned i){
        if(stack)c.insert(c.end(),{0xc7,0x44,0x24,static_cast<std::uint8_t>(0x10+4*i)});
        else{c.insert(c.end(),{0xc7,0x05});word(0x13300+4*i);}
        word(vals[i]);
    };
    for(unsigned i=0;i<vals.size();++i){if(partial&&i==9)continue;write(i);}
    if(duplicate)write(0);
    if(stack){
        // Six-argument CreateDevice, one output argument before the LEA;
        // ESP is four bytes below the initial store base at LEA.
        c.insert(c.end(),{0x6a,0,0x8d,0x44,0x24,0x14,0x50,0x6a,0,0x6a,0,0x6a,1,0x6a,0});
    }else{c.push_back(0x68);word(0x13300);}
    c.push_back(0xe8);word(0x11200-(0x11000u+static_cast<std::uint32_t>(c.size())+4));c.push_back(0xc3);
    std::copy(c.begin(),c.end(),b.begin()+0x1000);b[0x1200]=0xc3;return b;
}
DeviceResearch discover(const Xbe& x,bool stack){
    SymbolScan s{x.hash(),sha256(Bytes{1}),{{0x11200,5849,"D3D8",stack?"Direct3D_CreateDevice_5849":"D3DDevice_Reset_5849"}}};
    return discover_device_requests(x,s);
}
void suite(){
    for(bool stack:{false,true}){
        Xbe x(image(stack));auto r=discover(x,stack);
        check(r.requests.size()==1&&r.requests[0].complete_fields&&r.requests[0].fields.size()==13,"exact request");
        auto& q=r.requests[0];check(q.location==(stack?0x10:0x13300)&&q.budget&&q.budget->known_bytes==3686400,"normalized location and cost");
        auto alternatives=display_alternatives(q);
        check(alternatives.size()==4,"conditional alternatives");
        auto hd=std::find_if(alternatives.begin(),alternatives.end(),[](auto& a){return a.name=="720p-request";});
        check(hd!=alternatives.end()&&hd->nominal_bytes==11059200&&hd->delta_bytes==7372800,"HD nominal cost");
        check(device_research_json(r).find("\"resize_authorized\":false")!=std::string::npos,"no patch authority");
        Xbe partial(image(stack,true));auto p=discover(partial,stack);check(p.requests.size()==1&&!p.requests[0].complete_fields&&!p.requests[0].budget->depth_bytes&&display_alternatives(p.requests[0]).empty(),"missing depth");
        Xbe dup(image(stack,false,true));auto d=discover(dup,stack);check(d.requests.empty()&&d.unresolved_calls==1,"duplicate writer");
    }
    // Replace the target RET with a direct kernel import CALL and RET.
    // No unknown title-side transfer is excused by this exception.
    auto known=image(false);const Bytes imported{0xff,0x15,0,0x20,1,0,0xc3};
    std::copy(imported.begin(),imported.end(),known.begin()+0x1200);
    Xbe kernel(known);auto k=discover(kernel,false);
    check(k.requests.size()==1&&!k.incomplete,"known external kernel call");
    known[0x1202]=0x10;Xbe unknown(known);
    check(discover(unknown,false).incomplete,"unknown indirect call remains incomplete");
    Xbe x(image(false));SymbolScan conflict{x.hash(),sha256(Bytes{1}),{
        {0x11200,5849,"D3D8","D3DDevice_Reset_5849"},{0x11200,5849,"D3D8LTCG","D3DDevice_Reset"}}};
    check(discover_device_requests(x,conflict).requests.empty(),"LTCG conflict");
    std::stop_source stop;stop.request_stop();check(discover_device_requests(x,conflict,{},stop.get_token()).cancelled,"cancel");
}
}
int main(){try{suite();std::cout<<"native device request research passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
