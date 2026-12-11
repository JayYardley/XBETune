#include "xbt/model/coordinate_plan.hpp"
#include <algorithm>
#include <bit>
#include <cmath>
#include <limits>
#include <map>
#include <numbers>
#include <stdexcept>
namespace xbt::model {
namespace {
static_assert(sizeof(float)==4 && std::numeric_limits<float>::is_iec559);
void require(bool b,const char* why){if(!b)throw std::invalid_argument(why);}
bool opcode(std::uint8_t b){return b==0x68||(b>=0xb8&&b<=0xbf&&b!=0xbc&&b!=0xbd);}
void valid(float f){require(std::isfinite(f)&&std::fpclassify(f)!=FP_SUBNORMAL,"Nonfinite or subnormal float");}
float rounded(double d){require(std::isfinite(d)&&std::abs(d)<=std::numeric_limits<float>::max(),"Float overflow");auto f=static_cast<float>(d);valid(f);require(d==0.||f!=0.f,"Float underflow");return f;}
std::uint32_t bits(float v){return std::bit_cast<std::uint32_t>(v);}
void validate_rasters(const CoordinateGroup& g){(void)viewport_aspect(g.source,g.source_viewport);(void)viewport_aspect(g.target,g.target_viewport);}
}
float decode_float(InstructionBytes b){require(opcode(b[0]),"Unsupported immediate opcode");std::uint32_t u=0;for(unsigned i=0;i<4;++i)u|=std::uint32_t(b[i+1])<<(i*8);auto f=std::bit_cast<float>(u);valid(f);return f;}
InstructionBytes float_instruction(std::uint8_t op,float f){require(opcode(op),"Unsupported immediate opcode");valid(f);InstructionBytes b{op};auto u=bits(f);for(unsigned i=0;i<4;++i)b[i+1]=static_cast<std::uint8_t>(u>>(8*i));return b;}
CoordinatePlan plan_coordinates(std::span<const CoordinateGroup> groups){
    require(!groups.empty()&&groups.size()<=128,"Coordinate group count out of bounds");
    CoordinatePlan out;std::map<std::uint32_t,std::uint32_t> ranges;
    for(std::size_t k=0;k<groups.size();++k){
        auto& g=groups[k];bool fov=g.kind==CoordinateKind::horizontal_fov||g.kind==CoordinateKind::vertical_fov;
        require(g.sites.size()==(fov?1u:2u),"Incomplete coordinate group");
        require(g.convention==Convention::edge||g.convention==Convention::center_index,"Unknown coordinate convention");
        for(auto& s:g.sites){
            require(s.va&&s.va<=0xfffffffbu,"Invalid instruction VA");auto i=ranges.lower_bound(s.va);
            require((i==ranges.end()||std::uint64_t(s.va)+5<=i->first)&&(i==ranges.begin()||std::uint64_t(std::prev(i)->first)+5<=s.va),"Overlapping coordinate sites");
            ranges.emplace(s.va,5);
        }
        Point old{decode_float(g.sites[0].expected),fov?0.:decode_float(g.sites[1].expected)},next=old;
        switch(g.kind){
        case CoordinateKind::viewport_point:validate_rasters(g);next=remap(g.source_viewport,g.target_viewport,old,g.convention);break;
        case CoordinateKind::hud_point:
            require(g.convention==Convention::edge,"HUD anchor model requires edge coordinates");
            next=map_hud(g.source,g.target,old,g.anchor);break;
        case CoordinateKind::linear_texel:next=map_texel(old,g.source_texture,g.target_texture,g.convention);break;
        case CoordinateKind::reciprocal_texel:{
            auto s=texel_step(g.source_texture);require(bits(rounded(s.x))==bits(static_cast<float>(old.x))&&bits(rounded(s.y))==bits(static_cast<float>(old.y)),"Original reciprocal texel size differs");
            next=texel_step(g.target_texture);break;}
        case CoordinateKind::normalized_uv:next=normalized_uv(old);break;
        case CoordinateKind::horizontal_fov:case CoordinateKind::vertical_fov:{
            validate_rasters(g);auto f=horplus(old.x,fov&&g.kind==CoordinateKind::horizontal_fov?Axis::horizontal:Axis::vertical,
                viewport_aspect(g.source,g.source_viewport),viewport_aspect(g.target,g.target_viewport));
            next.x=g.kind==CoordinateKind::horizontal_fov?f.horizontal:old.x;break;}
        default:throw std::invalid_argument("Unknown coordinate kind");
        }
        for(std::size_t i=0;i<g.sites.size();++i){
            auto& s=g.sites[i];double v=i?next.y:next.x,prior=i?old.y:old.x;
            // Preserve exact bits for identity transforms, including signed zero.
            auto b=v==prior?s.expected:float_instruction(s.expected[0],rounded(v));
            if(fov){
                const double encoded=decode_float(b);
                require(encoded>0&&encoded<std::numbers::pi,"Rounded FOV is outside projection domain");
            }
            CoordinateEdit ed{s.va,s.expected,b,static_cast<std::uint32_t>(k)};out.changes+=ed.changed();out.sites.push_back(ed);
        }
    }
    return out;
}
}
