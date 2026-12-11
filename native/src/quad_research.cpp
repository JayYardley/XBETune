#include "xbt/quad_research.hpp"
#include <algorithm>
#include <set>
#include <sstream>
#include <string_view>

namespace xbt {
namespace {
std::string_view family(std::string_view name) {
    const auto suffix=name.rfind('_');
    if(suffix!=name.npos && name.size()-suffix==5 &&
       std::all_of(name.begin()+static_cast<std::ptrdiff_t>(suffix+1),name.end(),
           [](char c){return c>='0' && c<='9';}))
        name=name.substr(0,suffix);
    return name;
}
const char* storage_name(model::QuadStorage storage) {
    switch(storage) {
    case model::QuadStorage::absolute:return "absolute";
    case model::QuadStorage::stack:return "stack";
    case model::QuadStorage::frame:return "frame";
    }
    throw Error("Unknown quad storage kind");
}
}

QuadResearch discover_quad_research(const Xbe& x,const SymbolScan& scan,
                                   const Limits& limits,std::stop_token stop) {
    if(scan.source!=x.hash() || scan.symbols.size()>65536 ||
       !std::any_of(scan.helper.begin(),scan.helper.end(),[](auto n){return n!=0;}))
        throw Error("Quad research needs an exact-source completed symbol scan");
    QuadResearch out;
    out.source=x.hash();out.helper=scan.helper;
    auto blocked=[&](std::string reason){out.incomplete=true;out.blockers.push_back(std::move(reason));};
    if(stop.stop_requested()) {out.cancelled=true;out.incomplete=true;return out;}
    if(x.bytes().size()>32u*1024u*1024u) {
        blocked("Executable exceeds the current quad research size limit");
        return out;
    }
    std::set<std::uint32_t> shaders,draws;
    for(const auto& symbol:scan.symbols) {
        if(stop.stop_requested()) {out.cancelled=true;out.incomplete=true;return out;}
        if(symbol.name.size()>512 || symbol.library.size()>32) {
            blocked("Symbol field exceeds the completed scan bounds");return out;
        }
        const auto name=family(symbol.name);
        if(symbol.library=="D3D8" && name=="D3DDevice_SetVertexShader")
            shaders.insert(symbol.va);
        else if(symbol.library=="D3D8" && name=="D3DDevice_DrawVerticesUP")
            draws.insert(symbol.va);
        else if(name.find("SetVertexShader")!=name.npos || name.find("DrawVerticesUP")!=name.npos)
            ++out.unsupported_symbols;
    }
    if(shaders.size()==1)out.shader_target=*shaders.begin();
    else blocked(shaders.empty()?"No conventional shader target was identified":"Multiple shader targets require independent analysis");
    if(draws.size()==1)out.draw_target=*draws.begin();
    else blocked(draws.empty()?"No conventional user-vertex draw target was identified":"Multiple user-vertex draw targets require independent analysis");
    if(out.unsupported_symbols)
        blocked("Other shader or user-vertex draw variants remain outside this recognizer");
    if(stop.stop_requested()) {out.cancelled=true;out.incomplete=true;return out;}
    if(!out.shader_target || !out.draw_target)return out;
    if(out.shader_target==out.draw_target) {
        blocked("Shader and draw roles have the same symbol address");return out;
    }
    try {
        out.discovery=discover_xbe_quads(x,scan,*out.shader_target,*out.draw_target,limits,stop);
    } catch(const Error& e) {
        out.discovery={};
        if(stop.stop_requested())out.cancelled=true;
        else blocked(e.what());
        out.incomplete=true;
        return out;
    }
    if(stop.stop_requested()) {
        out.discovery={};out.cancelled=true;out.incomplete=true;return out;
    }
    if(out.discovery.unresolved_draws)
        blocked("Some decoded calls to the selected draw target have no supported quad construction");
    if(out.discovery.leads.empty())
        blocked("No supported quad construction was found; other rendering paths may exist");
    return out;
}

std::string quad_research_json(const QuadResearch& r) {
    std::ostringstream out;
    out<<"{\"schema\":\"xbetune-native-quad-research-v1\",\"source_sha256\":\""<<hex(r.source)
       <<"\",\"symbol_helper_sha256\":\""<<hex(r.helper)
       <<"\",\"evidence_level\":\"static_construction_leads\",\"cancelled\":"<<(r.cancelled?"true":"false")
       <<",\"incomplete\":"<<(r.incomplete?"true":"false")<<",\"shader_target\":";
    if(r.shader_target)out<<*r.shader_target;else out<<"null";
    out<<",\"draw_target\":";
    if(r.draw_target)out<<*r.draw_target;else out<<"null";
    out<<",\"unsupported_symbols\":"<<r.unsupported_symbols
       <<",\"unresolved_selected_draws\":"<<r.discovery.unresolved_draws<<",\"leads\":[";
    bool comma=false;
    for(const auto& q:r.discovery.leads) {
        if(comma)out<<',';
        comma=true;
        out<<"{\"shader_call\":"<<q.shader_call<<",\"draw_call\":"<<q.draw_call
           <<",\"storage\":"<<json_string(storage_name(q.storage))<<",\"buffer_va\":";
        if(q.storage==model::QuadStorage::absolute)out<<q.buffer;else out<<"null";
        out<<",\"frame_base\":";
        if(q.storage==model::QuadStorage::frame)out<<q.frame_base;else out<<"null";
        out<<",\"frame_bytes\":";
        if(q.storage==model::QuadStorage::frame)out<<q.frame_bytes;else out<<"null";
        out<<",\"construction_instructions\":"<<q.sequence.size()
           <<",\"store_count\":"<<q.stores.size()<<",\"vertex_bytes\":96}";
    }
    out<<"],\"blockers\":[";comma=false;
    for(const auto& reason:r.blockers) {
        if(comma)out<<',';
        comma=true;out<<json_string(reason);
    }
    out<<"],\"automatic_patch_eligible\":false,\"complete_rendering_coverage\":false,"
          "\"effective_state_verified\":false,\"texture_binding_verified\":false,"
          "\"storage_lifetime_verified\":false,\"gameplay_verified\":false}";
    return out.str();
}
}
