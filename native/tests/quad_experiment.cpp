#include "xbt/quad_experiment.hpp"
#include "fixture.hpp"
#include <algorithm>
#include <bit>
#include <iostream>
using namespace xbt;
namespace {
unsigned checks=0;
void check(bool b,const char* why){++checks;if(!b)throw Error(why);}
template<class F>void rejects(F f){++checks;try{f();}catch(const Error&){return;}throw Error("Expected refusal");}

void suite(unsigned mode,bool wide,bool reverse,bool normalized){
    const bool frame=mode==2,stack=mode==1;
    const int frame_base=wide?-160:-96;
    const unsigned frame_bytes=wide?256u:96u;
    auto b=test::fixture();Bytes code{0x90};
    auto word=[&](std::uint32_t v){for(unsigned i=0;i<4;++i)code.push_back(static_cast<std::uint8_t>(v>>(8*i)));};
    auto push=[&](std::uint32_t v){code.push_back(0x68);word(v);};
    auto call=[&](std::uint32_t target){auto va=0x11000u+static_cast<std::uint32_t>(code.size());code.push_back(0xe8);word(target-va-5);return va;};
    if(frame){
        // A real direct caller reaches the full frame function.
        code={0xe8,1,0,0,0,0xc3,0x55,0x8b,0xec};
        if(wide){code.insert(code.end(),{0x81,0xec});word(frame_bytes);}
        else code.insert(code.end(),{0x83,0xec,static_cast<std::uint8_t>(frame_bytes)});
    }else if(stack){
        if(wide){code.insert(code.end(),{0x81,0xec});word(96);}
        else code.insert(code.end(),{0x83,0xec,96});
    }
    push(0x104);call(0x11800);
    for(unsigned k=0;k<24;++k){
        const auto n=reverse?23-k:k,i=n/6,j=n%6,offset=n*4;
        std::array<float,6> f{(i%2?640.f:0.f)-.5f,(i/2?480.f:0.f)-.5f,0,1,
            i%2?(normalized?1.f:640.f):0.f,i/2?(normalized?1.f:480.f):0.f};
        if(frame){
            const auto disp=frame_base+static_cast<int>(offset);
            if(wide){code.insert(code.end(),{0xc7,0x85});word(static_cast<std::uint32_t>(disp));}
            else code.insert(code.end(),{0xc7,0x45,static_cast<std::uint8_t>(disp)});
        }else if(stack){
            if(wide){code.insert(code.end(),{0xc7,0x84,0x24});word(offset);}
            else if(!offset)code.insert(code.end(),{0xc7,0x04,0x24});
            else code.insert(code.end(),{0xc7,0x44,0x24,static_cast<std::uint8_t>(offset)});
        }else{code.insert(code.end(),{0xc7,5});word(0x13300+offset);}
        word(std::bit_cast<std::uint32_t>(f[j]));
    }
    push(24);
    if(frame){
        if(wide){code.insert(code.end(),{0x8d,0x85});word(static_cast<std::uint32_t>(frame_base));}
        else code.insert(code.end(),{0x8d,0x45,static_cast<std::uint8_t>(frame_base)});
        code.push_back(0x50);
    }else if(stack)code.insert(code.end(),{0x8d,0x44,0x24,4,0x50});
    else push(0x13300);
    push(4);push(6);const auto draw=call(0x11810);
    if(frame)code.push_back(0xc9);
    else if(stack){
        if(wide){code.insert(code.end(),{0x81,0xc4});word(96);}
        else code.insert(code.end(),{0x83,0xc4,96});
    }
    code.push_back(0xc3);
    std::copy(code.begin(),code.end(),b.begin()+0x1000);
    b[0x1800]=0xc2;b[0x1801]=4;b[0x1802]=0;
    b[0x1810]=0xc2;b[0x1811]=16;b[0x1812]=0;
    Xbe x(b);
    SymbolScan scan{x.hash(),sha256(Bytes{'s'}),{
        {0x11800,5849,"D3D8","D3DDevice_SetVertexShader_5849"},
        {0x11810,5849,"D3D8","D3DDevice_DrawVerticesUP_5849"}}};
    const auto d=discover_xbe_quads(x,scan,0x11800,0x11810);
    check(d.leads.size()==1&&!d.unresolved_draws,"exact quad lead");
    const Bytes config{'c'},hardware{'h'};
    QuadExperimentReview r;
    r.scope={x.hash(),sha256(hardware),sha256(config),"default.xbe"};r.symbols=scan;
    r.shader_target=0x11800;r.draw_target=0x11810;r.draw_call=draw;r.original=d.leads[0];
    r.geometry={{0,0,640,480},{0,0,1280,720},{640,480},{1280,720},
        model::Convention::center_index,normalized?model::UvKind::normalized:model::UvKind::linear};
    r.abi_reviewed=r.private_storage_reviewed=r.consumer_closure_reviewed=
        r.effective_state_reviewed=r.viewport_texture_reviewed=r.conventions_reviewed=true;
    if(stack||frame){rejects([&]{generate_quad_experiment(x,r,config,hardware);});r.stack_lifetime_reviewed=true;}
    const auto p=generate_quad_experiment(x,r,config,hardware);
    check(p.stores.size()==24&&restore(p.transaction.image,p.transaction)==b,"quad transaction rollback");
    check(generate_quad_experiment(x,r,config,hardware).plan==p.plan,"deterministic quad plan");
    Xbe y(p.transaction.image);auto new_scan=scan;new_scan.source=y.hash();
    const auto updated=discover_xbe_quads(y,new_scan,0x11800,0x11810);
    check(updated.leads.size()==1&&!updated.unresolved_draws,"candidate rediscovery");
    const auto& q=updated.leads[0];
    for(unsigned n=0;n<24;++n){
        const auto i=n/6,j=n%6;
        const std::array<float,6> expected{(i%2?1280.f:0.f)-.5f,(i/2?720.f:0.f)-.5f,0,1,
            i%2?(normalized?1.f:1280.f):0.f,i/2?(normalized?1.f:720.f):0.f};
        check(std::bit_cast<float>(q.stores[n].bits)==expected[j],"all encoded fields match reviewed geometry");
        const auto& original=d.leads[0].stores[n];
        auto before=x.read(original.va,original.immediate_offset);
        auto after=y.read(original.va,original.immediate_offset);
        check(before&&after&&std::equal(before->begin(),before->end(),after->begin()),"store addressing unchanged");
        if(j==2||j==3||(normalized&&j>=4))check(q.stores[n].bits==original.bits,"preserved depth RHW or normalized UV");
    }
    for(auto member:{&QuadExperimentReview::abi_reviewed,&QuadExperimentReview::private_storage_reviewed,
            &QuadExperimentReview::consumer_closure_reviewed,&QuadExperimentReview::effective_state_reviewed,
            &QuadExperimentReview::viewport_texture_reviewed,&QuadExperimentReview::conventions_reviewed}){
        auto bad=r;bad.*member=false;rejects([&]{generate_quad_experiment(x,bad,config,hardware);});
    }
    auto bad=r;bad.original.stores[0].bits^=1;
    rejects([&]{generate_quad_experiment(x,bad,config,hardware);});
    bad=r;bad.scope.source[0]^=1;rejects([&]{generate_quad_experiment(x,bad,config,hardware);});
    bad=r;bad.symbols.source[0]^=1;rejects([&]{generate_quad_experiment(x,bad,config,hardware);});
    rejects([&]{generate_quad_experiment(x,r,Bytes{'x'},hardware);});
    rejects([&]{generate_quad_experiment(x,r,config,Bytes{'x'});});
    bad=r;bad.geometry.target=bad.geometry.source;bad.geometry.target_texture=bad.geometry.source_texture;
    rejects([&]{generate_quad_experiment(x,bad,config,hardware);});
    std::stop_source stop;stop.request_stop();
    rejects([&]{generate_quad_experiment(x,r,config,hardware,{},stop.get_token());});
    Limits limited;limited.instructions=1;
    rejects([&]{generate_quad_experiment(x,r,config,hardware,limited);});

    if(frame){
        check(d.leads[0].frame_base==frame_base&&d.leads[0].frame_bytes==frame_bytes,"frame extent and direct caller");
        auto broken=b;broken[draw-0x10000+5]=0x90;Xbe z(broken);scan.source=z.hash();
        check(discover_xbe_quads(z,scan,0x11800,0x11810).leads.empty(),"wrong frame release refused");
        broken=b;broken[0x1000]=0xe9;Xbe jump(broken);scan.source=jump.hash();
        check(discover_xbe_quads(jump,scan,0x11800,0x11810).leads.empty(),"alternate frame entry refused");
        broken=b;test::put(broken,0x128,0x11006^0xa8fc57ab);Xbe entry(broken);scan.source=entry.hash();
        check(discover_xbe_quads(entry,scan,0x11800,0x11810).leads.size()==1,"full frame at actual entry supported");
        // A named target inside the frame is recursion, not a separate API.
        broken=b;const auto call_va=d.leads[0].shader_call;
        test::put(broken,call_va-0x10000+1,0x11006-call_va-5);Xbe recursive(broken);
        scan.source=recursive.hash();scan.symbols[0].va=0x11006;
        check(discover_xbe_quads(recursive,scan,0x11006,0x11810).leads.empty(),"recursive shader target refused");
    }else if(stack){
        auto broken=b;broken[draw-0x10000+7]=92;Xbe z(broken);scan.source=z.hash();
        check(discover_xbe_quads(z,scan,0x11800,0x11810).leads.empty(),"wrong stack release refused");
    }else{
        auto aliased=b;const auto end=draw-0x10000+5;
        aliased[end]=0x68;test::put(aliased,end+1,0x13300);aliased[end+5]=0xc3;
        Xbe z(aliased);scan.source=z.hash();
        check(discover_xbe_quads(z,scan,0x11800,0x11810).leads.empty(),"alternate buffer consumer refused");
        for(auto flags:{2u,7u,1u}){
            auto broken=b;test::put(broken,0x280+2*56,flags);Xbe invalid(broken);scan.source=invalid.hash();
            check(discover_xbe_quads(invalid,scan,0x11800,0x11810).leads.empty(),"unqualified absolute storage refused");
        }
        for(const auto& ini:std::array<Bytes,2>{Bytes{},Bytes(256u*1024u+1,'c')}){
            bad=r;bad.scope.configuration=sha256(ini);
            rejects([&]{generate_quad_experiment(x,bad,ini,hardware);});
        }
        for(const auto& hw:std::array<Bytes,2>{Bytes{},Bytes(65537,'h')}){
            bad=r;bad.scope.hardware_profile=sha256(hw);
            rejects([&]{generate_quad_experiment(x,bad,config,hw);});
        }
        for(const auto* path:{"../default.xbe","DEFAULT.XBE","sub//default.xbe","c:/default.xbe"}){
            bad=r;bad.scope.relative_xbe=path;
            rejects([&]{generate_quad_experiment(x,bad,config,hardware);});
        }
        bad=r;bad.symbols.helper={};rejects([&]{generate_quad_experiment(x,bad,config,hardware);});
        bad=r;bad.symbols.symbols.push_back({0x11800,5849,"D3D8","D3DDevice_Reset"});
        rejects([&]{generate_quad_experiment(x,bad,config,hardware);});
        // Move only the shader to decoded but non-preloaded executable data.
        auto unloaded=b;test::put(unloaded,0x280+56,4);unloaded[0x2800]=0xc2;unloaded[0x2801]=4;
        test::put(unloaded,r.original.shader_call-0x10000+1,0x12800-r.original.shader_call-5);
        Xbe demand_loaded(unloaded);scan=r.symbols;scan.source=demand_loaded.hash();scan.symbols[0].va=0x12800;
        rejects([&]{discover_xbe_quads(demand_loaded,scan,0x12800,0x11810);});
    }
}
}
int main(){try{
    for(unsigned mode=0;mode<3;++mode)for(bool wide:{false,true})for(bool reverse:{false,true})for(bool normalized:{false,true})
        suite(mode,wide,reverse,normalized);
    std::cout<<"quad experiment integration: "<<checks<<" checks passed\n";return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
