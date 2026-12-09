#include "xbt/graphics.hpp"
#include "xbt/secondary_format.hpp"
#include "xbt/secondary_resize.hpp"
#include <fstream>
#include <random>
#include "fixture.hpp"
#include <iostream>
using namespace xbt;
namespace {
void check(bool v,const char* msg){if(!v)throw Error(msg);}
template<class F>void rejects(F f){try{f();}catch(const Error&){return;}throw Error("Expected refusal");}
void resize_suite(){
    auto b=xbt::test::fixture();Bytes code{0x90};
    auto word=[&](std::uint32_t v){for(unsigned i=0;i<4;++i)code.push_back(static_cast<std::uint8_t>(v>>(8*i)));};
    auto push=[&](std::uint32_t v){code.push_back(0x68);word(v);};
    auto slot=[&](std::uint32_t v){code.insert(code.end(),{0xff,0x35});word(v);};
    auto call=[&](std::uint32_t va){auto site=0x11000u+static_cast<std::uint32_t>(code.size());code.push_back(0xe8);word(va-site-5);return site;};
    push(0x13300);push(6);push(720);push(1280);auto color=call(0x11800);
    push(0x13304);push(0x2a);push(720);push(1280);auto depth=call(0x11800);
    slot(0x13304);slot(0x13300);auto binding=call(0x11810);
    const std::array<std::uint32_t,6> fields{0,0,1280,720,0,0x3f800000};
    for(unsigned i=0;i<6;++i){code.insert(code.end(),{0xc7,0x05});word(0x13340+4*i);word(fields[i]);}
    push(0x13340);auto viewport=call(0x11820);
    slot(0x13300);call(0x11830);slot(0x13304);call(0x11830);code.push_back(0xc3);
    std::copy(code.begin(),code.end(),b.begin()+0x1000);
    for(auto o:{0x1800,0x1810,0x1820,0x1830})b[o]=0xc3;
    Xbe x(b);SecondaryResizeReview r;r.scope={x.hash(),sha256(Bytes{'h'}),sha256(Bytes{'c'}),"default.xbe"};
    r.symbols={x.hash(),sha256(Bytes{1}),{{0x11800,5849,"D3D8","D3DDevice_CreateImageSurface_5849"},
        {0x11810,5849,"D3D8","D3DDevice_SetRenderTarget_5849"},{0x11820,5849,"D3D8","D3DDevice_SetViewport_5849"},
        {0x11830,5849,"D3D8","D3DResource_Release_5849"}}};
    r.color={color,0x11800,0x13300,1280,720,6};r.depth=SecondaryFormatSite{depth,0x11800,0x13304,1280,720,0x2a};
    r.binding_call=binding;r.viewport_call=viewport;r.viewport_target=0x11820;r.viewport_slot=0x13340;r.width=640;r.height=360;
    r.private_ownership_reviewed=r.abi_reviewed=r.layout_reviewed=r.viewport_restore_reviewed=r.projection_reviewed=
        r.screen_space_reviewed=r.sampling_consumers_reviewed=true;
    auto p=generate_secondary_resize(x,r);
    check(p.writers.size()==6&&p.nominal_savings==std::vector<std::uint64_t>{2764800,2764800}&&restore(p.transaction.image,p.transaction)==b,"atomic paired resize");
    Xbe y(p.transaction.image);auto scan=r.symbols;scan.source=y.hash();auto graph=discover_graphics(y,scan);
    check(graph.origins.size()==2&&graph.origins[0].width==640&&graph.origins[1].height==360,"both resources resized");
    check(u32(*y.read(binding+5+20,10),6)==640&&u32(*y.read(binding+5+30,10),6)==360,"viewport resized");
    auto wrong=r;wrong.depth.reset();rejects([&]{generate_secondary_resize(x,wrong);});
    wrong=r;wrong.width=800;rejects([&]{generate_secondary_resize(x,wrong);});
    wrong=r;wrong.screen_space_reviewed=false;rejects([&]{generate_secondary_resize(x,wrong);});
    wrong=r;wrong.viewport_slot+=4;rejects([&]{generate_secondary_resize(x,wrong);});
    auto changed=b;xbt::test::put(changed,binding-0x10000+5+6,1);Xbe bad(changed);
    wrong=r;wrong.scope.source=wrong.symbols.source=bad.hash();rejects([&]{generate_secondary_resize(bad,wrong);});
    namespace fs=std::filesystem;
    auto dir=fs::temp_directory_path()/("xbt-resize-test-"+std::to_string(std::random_device{}()));check(fs::create_directory(dir),"resize scratch");
    struct Clean{fs::path p;~Clean(){std::error_code ec;fs::remove_all(p,ec);}} clean{dir};
    auto input=dir/"original.xbe";{std::ofstream f(input,std::ios::binary);f.write(reinterpret_cast<const char*>(b.data()),static_cast<std::streamsize>(b.size()));}
    auto saved=export_secondary_resize(input,dir/"trial",r);
    check(saved.plan==p.plan&&verify_secondary_resize(dir/"trial",r).plan==p.plan&&load(input)==b,"sealed resize trial");
    fs::remove(dir/"trial"/"complete.sha256");rejects([&]{verify_secondary_resize(dir/"trial",r);});
}
void suite(){
    resize_suite();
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
    SecondaryFormatReview review;
    review.scope={x.hash(),sha256(Bytes{'h'}),sha256(Bytes{'c'}),"default.xbe"};review.symbols=scan;
    auto& origin=r.origins[0];review.sites.push_back({origin.call_va,origin.target,origin.output_slot,origin.width,origin.height,origin.format});
    review.private_secondary_reviewed=review.ownership_reviewed=review.consumers_reviewed=review.layout_reviewed=review.color_alpha_dither_reviewed=true;
    auto patch=generate_secondary_format_experiment(x,review);
    check(patch.edits.size()==1&&patch.edits[0].nominal_saving==1843200&&patch.edits[0].new_format==5&&
        restore(patch.transaction.image,patch.transaction)==b,"secondary format trial and rollback");
    Xbe changed(patch.transaction.image);auto changed_scan=scan;changed_scan.source=changed.hash();auto cg=discover_graphics(changed,changed_scan);
    check(cg.origins[0].format==5&&cg.origins[0].width==1280&&cg.origins[1].format==0x2a,"other resource unchanged");
    auto bad_review=review;bad_review.private_secondary_reviewed=false;rejects([&]{generate_secondary_format_experiment(x,bad_review);});
    bad_review=review;bad_review.sites[0].format=7;rejects([&]{generate_secondary_format_experiment(x,bad_review);});
    bad_review=review;bad_review.sites.push_back(review.sites.front());rejects([&]{generate_secondary_format_experiment(x,bad_review);});
    bad_review=review;auto& d2=r.origins[1];bad_review.sites={{d2.call_va,d2.target,d2.output_slot,d2.width,d2.height,d2.format}};
    bad_review.depth_stencil_precision_reviewed=true;rejects([&]{generate_secondary_format_experiment(x,bad_review);}); // no release
    namespace fs=std::filesystem;
    auto dir=fs::temp_directory_path()/("xbt-secondary-test-"+std::to_string(std::random_device{}()));
    check(fs::create_directory(dir),"secondary scratch");
    struct Clean{fs::path p;~Clean(){std::error_code ec;fs::remove_all(p,ec);}} clean{dir};
    auto input=dir/"original.xbe";{std::ofstream f(input,std::ios::binary);f.write(reinterpret_cast<const char*>(b.data()),static_cast<std::streamsize>(b.size()));}
    auto saved=export_secondary_format_experiment(input,dir/"trial",review);
    check(saved.plan==patch.plan&&verify_secondary_format_experiment(dir/"trial",review).plan==patch.plan&&load(input)==b,"sealed secondary trial");
    fs::remove(dir/"trial"/"complete.sha256");rejects([&]{verify_secondary_format_experiment(dir/"trial",review);});
    check(graphics_research_json(r).find("\"resize_authorized\":false")!=std::string::npos,"no authority");
    auto wrong=scan;wrong.source[0]^=1;rejects([&]{discover_graphics(x,wrong);});
    wrong=scan;wrong.symbols.push_back({0x11200,5849,"D3D8LTCG","D3DDevice_CreateImageSurface"});auto conflict=discover_graphics(x,wrong);
    check(conflict.origins.size()==1&&conflict.incomplete,"conflicting symbol");
    std::stop_source stop;stop.request_stop();check(discover_graphics(x,scan,{},stop.get_token()).cancelled,"cancel");
}
}
int main(){try{suite();std::cout<<"native graphics research passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
