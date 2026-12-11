#include "xbt/quad_research.hpp"
#include "fixture.hpp"
#include <algorithm>
#include <array>
#include <bit>
#include <iostream>

using namespace xbt;
namespace {
std::size_t checks{};
void check(bool value,const char* why) {
    ++checks;
    if(!value)throw Error(why);
}
template<class F>void rejects(F operation) {
    ++checks;
    try {operation();}catch(const Error&){return;}
    throw Error("Expected exact-source refusal");
}
Bytes original(bool supported=true) {
    auto bytes=test::fixture();
    Bytes code{0x90};
    auto word=[&](std::uint32_t value){for(unsigned i=0;i<4;++i)code.push_back(static_cast<std::uint8_t>(value>>(8*i)));};
    auto push=[&](std::uint32_t value){code.push_back(0x68);word(value);};
    auto call=[&](std::uint32_t target){
        const auto va=0x11000u+static_cast<std::uint32_t>(code.size());
        code.push_back(0xe8);word(target-va-5);
    };
    push(0x104);call(0x11800);
    for(unsigned vertex=0;vertex<4;++vertex) {
        const std::array<float,6> fields{
            vertex%2?640.f:0.f,vertex/2?480.f:0.f,0.f,1.f,
            vertex%2?1.f:0.f,vertex/2?1.f:0.f};
        for(unsigned field=0;field<6;++field) {
            code.insert(code.end(),{0xc7,0x05});word(0x13300+vertex*24+field*4);
            word(std::bit_cast<std::uint32_t>(fields[field]));
        }
    }
    push(supported?24u:20u);push(0x13300);push(4);push(6);call(0x11810);
    code.push_back(0xc3);
    std::copy(code.begin(),code.end(),bytes.begin()+0x1000);
    bytes[0x1800]=0xc2;bytes[0x1801]=4;
    bytes[0x1810]=0xc2;bytes[0x1811]=16;
    return bytes;
}
SymbolScan symbols(const Xbe& x) {
    return {x.hash(),sha256(Bytes{'s'}),{
        {0x11800,5849,"D3D8","D3DDevice_SetVertexShader_5849"},
        {0x11810,5849,"D3D8","D3DDevice_DrawVerticesUP_5849"}}};
}
void suite() {
    const auto bytes=original();const Xbe x(bytes);const auto scan=symbols(x);
    const auto result=discover_quad_research(x,scan);
    check(result.source==x.hash()&&result.helper==scan.helper,"exact research identity");
    check(result.shader_target==0x11800&&result.draw_target==0x11810,"automatic conventional targets");
    check(result.discovery.leads.size()==1&&!result.discovery.unresolved_draws,"whole construction discovered");
    check(!result.incomplete&&!result.cancelled&&result.blockers.empty(),"supported inventory status");
    check(result.discovery.leads[0].storage==model::QuadStorage::absolute,"storage is explicit");
    const auto json=quad_research_json(result);
    check(json==quad_research_json(discover_quad_research(x,scan)),"deterministic discovery report");
    check(json.find("\"automatic_patch_eligible\":false")!=json.npos&&
          json.find("\"complete_rendering_coverage\":false")!=json.npos&&
          json.find("\"effective_state_verified\":false")!=json.npos&&
          json.find("\"texture_binding_verified\":false")!=json.npos&&
          json.find("\"storage_lifetime_verified\":false")!=json.npos&&
          json.find("\"gameplay_verified\":false")!=json.npos,"static evidence limits remain explicit");
    check(json.find("\"frame_base\":null")!=json.npos&&json.find("\"store_count\":24")!=json.npos,"typed inventory fields");

    auto bad=scan;bad.source[0]^=1;
    rejects([&]{discover_quad_research(x,bad);});
    bad=scan;bad.helper={};rejects([&]{discover_quad_research(x,bad);});
    bad=scan;bad.symbols.resize(65537);rejects([&]{discover_quad_research(x,bad);});
    bad=scan;bad.symbols[0].name.assign(513,'x');
    check(discover_quad_research(x,bad).incomplete,"bounded symbol fields");

    bad=scan;bad.symbols.pop_back();
    auto missing=discover_quad_research(x,bad);
    check(missing.incomplete&&!missing.draw_target&&missing.discovery.leads.empty(),"missing target is unresolved");
    bad=scan;bad.symbols.push_back({0x11900,5849,"D3D8","D3DDevice_SetVertexShader"});
    auto multiple=discover_quad_research(x,bad);
    check(multiple.incomplete&&!multiple.shader_target&&multiple.discovery.leads.empty(),"multiple shader targets need evidence");
    bad=scan;bad.symbols.push_back({0x11910,5849,"D3D8","D3DDevice_DrawVerticesUP"});
    multiple=discover_quad_research(x,bad);
    check(multiple.incomplete&&!multiple.draw_target&&multiple.discovery.leads.empty(),"multiple draw targets need evidence");
    bad=scan;bad.symbols.push_back(scan.symbols[0]);
    check(quad_research_json(discover_quad_research(x,bad))==json,"duplicate compatible symbol is stable");
    bad=scan;bad.symbols.push_back({0x11800,5849,"D3D8","unrelated_function"});
    auto conflict=discover_quad_research(x,bad);
    check(conflict.incomplete&&conflict.discovery.leads.empty(),"conflicting exact target prevents discovery");
    bad=scan;bad.symbols[1].va=0x11800;
    check(discover_quad_research(x,bad).incomplete,"same address cannot serve both target roles");
    bad=scan;bad.symbols.push_back({0x11910,5849,"D3D8LTCG","D3DDevice_DrawVerticesUP"});
    const auto partial=discover_quad_research(x,bad);
    check(partial.incomplete&&partial.unsupported_symbols==1&&partial.discovery.leads.size()==1,
          "unsupported variant preserves independent supported lead");
    const Xbe unsupported(original(false));
    const auto unresolved=discover_quad_research(unsupported,symbols(unsupported));
    check(unresolved.incomplete&&unresolved.discovery.unresolved_draws==1&&unresolved.discovery.leads.empty(),
          "unsupported stride stays unresolved");
    const auto limited=discover_quad_research(x,scan,Limits{.instructions=3});
    check(limited.incomplete&&limited.discovery.leads.empty(),"decode budget is not a clean inventory");
    std::stop_source stop;stop.request_stop();
    const auto cancelled=discover_quad_research(x,scan,{},stop.get_token());
    check(cancelled.cancelled&&cancelled.incomplete&&cancelled.discovery.leads.empty(),"cancelled discovery has no leads");
    auto escaped=result;escaped.blockers={"quote \" slash \\ newline\n"};
    const auto escaped_json=quad_research_json(escaped);
    check(escaped_json.find(R"(quote \" slash \\ newline\u000a)")!=escaped_json.npos,"report escapes reasons");
    check(x.bytes().size()==bytes.size()&&std::equal(bytes.begin(),bytes.end(),x.bytes().begin()),"research leaves source untouched");
}
}
int main() {
    try {suite();std::cout<<checks<<" quad research assertions passed\n";return 0;}
    catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
