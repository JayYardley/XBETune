#include "xbt/graphics.hpp"
#include "fixture.hpp"
#include <iostream>
using namespace xbt;
namespace {
void check(bool v,const char* msg){if(!v)throw Error(msg);}
template<class F>void rejects(F f){try{f();}catch(const Error&){return;}throw Error("Expected refusal");}
void suite(){
    auto dxt=texture_cost(256,256,0x0c,0);check(dxt&&dxt->levels==9&&dxt->bytes==43704,"DXT1 full mip chain");
    check(texture_cost(256,256,0x0e,1)->bytes==65536&&texture_cost(2,2,0x0f,0)->bytes==32,"block minimum and DXT3/5");
    check(texture_cost(256,128,0x06,0)->bytes==174764,"rectangular mip chain");
    check(!texture_cost(256,128,0x12,0)&&!texture_cost(3,4,0x0c,0)&&!texture_cost(4,4,0x0c,4)&&!texture_cost(0,4,6,1),"unknown or unsupported texture layouts");
    SurfaceLayout l{1280,720,0x06};auto cost=surface_cost(l);check(cost&&cost->bytes==3686400,"720p color");
    l.format=0x05;check(surface_cost(l)->bytes==1843200,"16 bit");
    l.sample_mode=0x1022;check(surface_cost(l)->bytes==7372800,"AA dimensions");
    l.sample_mode=0x11;l.row_alignment=256;l.pitch=2559;check(!surface_cost(l),"undersized pitch");
    l.pitch.reset();l.width=641;l.height=481;l.height_alignment=32;l.allocation_alignment=4096;
    auto c=surface_cost(l);check(c&&c->pitch==1536&&c->rows==512&&c->bytes==786432,"aligned layout");
    DisplayBudget d{{1280,720,0x06},2,true,0x2a};auto dc=display_cost(d);
    check(dc&&dc->known_bytes==11059200&&dc->depth_bytes==3686400,"backbuffers and depth");
    d.depth_format=0x999;check(!display_cost(d)->depth_bytes,"unknown depth");d.auto_depth=false;check(display_cost(d)->depth_bytes==0,"disabled depth");
    d.color.format=0x2a;check(!display_cost(d),"wrong role");
    const std::vector<SurfaceInterval> lifetimes{{1,0,2,1024},{1,0,2,1024},{2,2,4,2048},{3,1,3,{}}};
    auto peak=surface_peak(lifetimes);check(peak.known_peak_bytes==2048&&peak.unknown_peak_allocations==1,"half open dedup");
    auto bad=lifetimes;bad[1].last=3;rejects([&]{surface_peak(bad);});
    auto b=xbt::test::fixture();Bytes code{0x90};
    auto word=[&](std::uint32_t v){for(unsigned i=0;i<4;++i)code.push_back(static_cast<std::uint8_t>(v>>(i*8)));};
    auto push=[&](std::uint32_t v){code.push_back(0x68);word(v);};
    auto slot=[&](std::uint32_t v){code.insert(code.end(),{0xff,0x35});word(v);};
    auto call=[&](std::uint32_t va){code.push_back(0xe8);word(va-(0x11000u+static_cast<std::uint32_t>(code.size())+4));};
    push(0x13300);push(0x06);push(720);push(1280);call(0x11200);
    push(0x13304);push(0x2a);push(720);push(1280);call(0x11210);
    slot(0x13304);slot(0x13300);call(0x11220);
    slot(0x13300);call(0x11230);code.push_back(0xc3);
    std::copy(code.begin(),code.end(),b.begin()+0x1000);
    b[0x1200]=0xc3;b[0x1210]=0xc3;b[0x1220]=0xc3;b[0x1230]=0xc3;
    Xbe x(b);SymbolScan scan{x.hash(),sha256(Bytes{1}),{
        {0x11200,5849,"D3D8","D3DDevice_CreateImageSurface_5849"},
        {0x11210,5849,"D3D8","D3DDevice_CreateImageSurface_5849"},
        {0x11220,5849,"D3D8","D3DDevice_SetRenderTarget_5849"},
        {0x11230,5849,"D3D8","D3DResource_Release_5849"}}};
    auto r=discover_graphics(x,scan);
    check(r.origins.size()==2&&r.bindings.size()==1&&r.origins[0].color_bindings.size()==1&&
        r.origins[1].depth_bindings.size()==1&&r.origins[0].releases.size()==1,"conditional slot links");
    check(r.origins[0].nominal_bytes==3686400&&r.origins[1].nominal_bytes==3686400,"nominal cost");
    check(graphics_research_json(r).find("\"resize_authorized\":false")!=std::string::npos,"no authority");
    auto wrong=scan;wrong.source[0]^=1;rejects([&]{discover_graphics(x,wrong);});
    wrong=scan;wrong.symbols.push_back({0x11200,5849,"D3D8LTCG","D3DDevice_CreateImageSurface"});auto conflict=discover_graphics(x,wrong);
    check(conflict.origins.size()==1&&conflict.incomplete,"conflicting symbol");
    std::stop_source stop;stop.request_stop();check(discover_graphics(x,scan,{},stop.get_token()).cancelled,"cancel");
}
}
int main(){try{suite();std::cout<<"native graphics research passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
