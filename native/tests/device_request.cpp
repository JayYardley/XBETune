#include "xbt/device_request.hpp"
#include "xbt/display_experiment.hpp"
#include <fstream>
#include <random>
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
template<class F>void rejects(F f){try{f();}catch(const Error&){return;}throw Error("Expected display refusal");}
DisplayReductionReview reviewed(const Xbe& x,bool stack,DisplayReduction reduction){
    DisplayReductionReview r;r.scope={x.hash(),sha256(Bytes{'h'}),sha256(Bytes{'c'}),"default.xbe"};
    r.symbols={x.hash(),sha256(Bytes{1}),{{0x11200,5849,"D3D8",stack?"Direct3D_CreateDevice_5849":"D3DDevice_Reset_5849"}}};
    r.reduction=reduction;r.lifecycle_reviewed=r.consumers_reviewed=r.layout_reviewed=r.buffer_indices_timing_reviewed=
        r.resolve_reviewed=r.color_alpha_dither_reviewed=r.depth_stencil_precision_reviewed=true;
    auto found=discover_device_requests(x,r.symbols);
    for(auto& q:found.requests){DisplaySiteReview s;s.call_va=q.call_va;s.target=q.target;for(auto& f:q.fields)s.fields[f.offset/4]=f.value;r.sites.push_back(s);}
    return r;
}
void experiments(){
    namespace fs=std::filesystem;
    for(bool stack:{false,true}){
        Xbe x(image(stack));
        for(auto kind:{DisplayReduction::one_fewer_buffer,DisplayReduction::color16,DisplayReduction::depth16}){
            auto r=reviewed(x,stack,kind);auto p=generate_display_experiment(x,r);
            check(p.sites.size()==1&&p.minimum_nominal_saving>0&&restore(p.transaction.image,p.transaction)==Bytes(x.bytes().begin(),x.bytes().end()),"atomic reversible display trial");
            auto& s=p.sites[0];check(s.expected_fields[0]==640&&s.expected_fields[1]==480&&s.nominal_before==3686400,"unchanged resolution");
            check(p.minimum_nominal_saving==(kind==DisplayReduction::depth16?614400u:1228800u),"per-request nominal saving");
            auto missing=r;missing.sites.clear();rejects([&]{generate_display_experiment(x,missing);});
            auto stale=r;stale.sites[0].fields[0]++;rejects([&]{generate_display_experiment(x,stale);});
            auto unreviewed=r;unreviewed.consumers_reviewed=false;rejects([&]{generate_display_experiment(x,unreviewed);});
            auto specific=r;specific.buffer_indices_timing_reviewed=specific.color_alpha_dither_reviewed=specific.depth_stencil_precision_reviewed=false;
            rejects([&]{generate_display_experiment(x,specific);});
            ProbeReport report;report.mailbox_report=true;report.sequence=1;report.intended.scope.source=p.transaction.candidate;
            DeviceSnapshot d;d.coherent=d.usable=true;d.completed=d.started=1;d.result=0;
            for(std::uint32_t i=0;i<13;++i)d.fields.push_back({4*i,s.expected_fields[i],0});
            report.observations.push_back({{ProbeKind::device,s.call_va,0},d,ProbeAcquisition::publication,1});
            check(compare_display_observations(p,report,true).all_requests_observed,"exact completed device request");
            auto bad=report;std::get<DeviceSnapshot>(bad.observations[0].value).fields[0].value=1280;
            check(compare_display_observations(p,bad,true).different==1,"runtime parameters differ");
            bad=report;std::get<DeviceSnapshot>(bad.observations[0].value).result=0x8007000eu;
            check(compare_display_observations(p,bad,true).failed==1,"failed device call");
            bad=report;bad.observations[0].acquisition=ProbeAcquisition::unavailable;
            check(compare_display_observations(p,bad,true).missing==1,"missing publication");
        }
    }
    auto b=image(false);xbt::test::put(b,0x1001+4*10+6,0x1021);
    Xbe aa(b);auto review=reviewed(aa,false,DisplayReduction::no_multisampling);
    auto trial=generate_display_experiment(aa,review);
    check(trial.sites.front().after==0x11&&trial.minimum_nominal_saving==3686400,"multisample reduction");
    auto no_resolve=review;no_resolve.resolve_reviewed=false;rejects([&]{generate_display_experiment(aa,no_resolve);});
    // Two complete consecutive requests; both must be edited, and
    // the nominal saving is the minimum, not the sum.
    auto multi=image(false);
    const std::size_t block=13*10+5+5;
    Bytes second(multi.begin()+0x1001,multi.begin()+0x1001+static_cast<std::ptrdiff_t>(block));
    auto start=0x1001+block;
    xbt::test::put(second,block-4,static_cast<std::uint32_t>(0x11200-(0x10000+start+block)));
    std::copy(second.begin(),second.end(),multi.begin()+static_cast<std::ptrdiff_t>(start));multi[start+block]=0xc3;
    Xbe mx(multi);auto mr=reviewed(mx,false,DisplayReduction::one_fewer_buffer);
    auto mp=generate_display_experiment(mx,mr);
    check(mp.sites.size()==2&&mp.minimum_nominal_saving==1228800,"grouped all-request reduction");
    auto partial=mr;partial.sites.pop_back();rejects([&]{generate_display_experiment(mx,partial);});
    auto dir=fs::temp_directory_path()/("xbt-display-test-"+std::to_string(std::random_device{}()));
    check(fs::create_directory(dir),"display temp directory");
    struct Cleanup{fs::path p;~Cleanup(){std::error_code ec;fs::remove_all(p,ec);}} cleanup{dir};
    auto original=dir/"original.xbe";{std::ofstream f(original,std::ios::binary);f.write(reinterpret_cast<const char*>(multi.data()),static_cast<std::streamsize>(multi.size()));}
    auto output=dir/"trial";auto exported=export_display_experiment(original,output,mr);
    check(verify_display_experiment(output,mr).plan==exported.plan&&load(original)==multi,"sealed display export");
    rejects([&]{export_display_experiment(original,output,mr);});
    fs::remove(output/"complete.sha256");rejects([&]{verify_display_experiment(output,mr);});
}
void suite(){
    experiments();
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
