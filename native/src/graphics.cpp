#include "xbt/graphics.hpp"
#include <algorithm>
#include <map>
#include <set>
#include <sstream>
namespace xbt {
std::optional<PixelFormat> xbox_pixel_format(std::uint32_t f){
    switch(f){
    case 0x05:case 0x11:case 0x03:case 0x1c:return PixelFormat{2,SurfaceRole::color};
    case 0x10:return PixelFormat{2,SurfaceRole::color,true};
    case 0x06:case 0x12:return PixelFormat{4,SurfaceRole::color,true};
    case 0x07:case 0x1e:return PixelFormat{4,SurfaceRole::color};
    case 0x2a:case 0x2e:return PixelFormat{4,SurfaceRole::depth,false,true,false};
    case 0x2b:case 0x2f:return PixelFormat{4,SurfaceRole::depth,false,true,true};
    case 0x2c:case 0x30:return PixelFormat{2,SurfaceRole::depth,false,false,false};
    case 0x2d:case 0x31:return PixelFormat{2,SurfaceRole::depth,false,false,true};
    default:return {};
    }
}
namespace {
std::optional<std::pair<unsigned,unsigned>> samples(std::uint32_t v){
    switch(v){
    case 0x11:return {{1,1}};
    case 0x1021:case 0x1121:case 0x2021:return {{2,1}};
    case 0x2012:return {{1,2}};
    case 0x1022:case 0x1222:case 0x2022:case 0x2222:return {{2,2}};
    case 0x1233:case 0x2233:return {{3,3}};
    default:return {};
    }
}
bool align_ok(std::uint32_t n){return n&&n<=65536&&(n&(n-1))==0;}
std::uint64_t aligned(std::uint64_t v,std::uint32_t a){return (v+a-1)/a*a;}
enum class Api{unknown,create,bind,copy,release,texture,texture_bind};
Api api(const SymbolMatch& s){
    if(s.library!="D3D8")return Api::unknown;
    auto n=std::string_view(s.name);
    auto i=n.rfind('_');
    if(i!=std::string_view::npos&&n.size()-i==5&&std::all_of(n.begin()+static_cast<std::ptrdiff_t>(i+1),n.end(),[](char c){return c>='0'&&c<='9';}))n=n.substr(0,i);
    if(n=="D3DDevice_CreateImageSurface")return Api::create;
    if(n=="D3DDevice_CreateTexture")return Api::texture;
    if(n=="D3DDevice_SetTexture")return Api::texture_bind;
    if(n=="D3DDevice_SetRenderTarget")return Api::bind;
    if(n=="D3DDevice_CopyRects")return Api::copy;
    if(n=="D3DResource_Release")return Api::release;
    return Api::unknown;
}
bool related(std::string_view n){return n.find("CreateImageSurface")!=n.npos||n.find("CreateTexture")!=n.npos||n.find("CreateCubeTexture")!=n.npos||n.find("CreateVolumeTexture")!=n.npos||(n.find("SetTexture")!=n.npos&&n.find("SetTextureStage")==n.npos&&n.find("SetTextureState")==n.npos)||n.find("SetRenderTarget")!=n.npos||n.find("CopyRects")!=n.npos||n.find("Resource_Release")!=n.npos;}
bool slot(const Xbe& x,std::uint32_t v){
    auto s=x.section(v);
    return v%4==0&&s&&s->preloaded()&&!s->executable()&&(s->flags&1)&&x.read(v,4)&&
        std::none_of(x.imports().begin(),x.imports().end(),[&](auto k){return k.slot==v;});
}
struct Arg{bool indirect=false;std::uint32_t value{},va{};};
std::optional<Arg> push(const Xbe& x,const Instruction& i){
    auto b=x.read(i.va,i.size);if(!b||i.flow!=Flow::normal)return {};
    if(i.size==5&&(*b)[0]==0x68)return Arg{false,u32(*b,1),i.va};
    if(i.size==2&&(*b)[0]==0x6a&&(*b)[1]<128)return Arg{false,(*b)[1],i.va};
    if(i.size==6&&(*b)[0]==0xff&&(*b)[1]==0x35&&slot(x,u32(*b,2)))return Arg{true,u32(*b,2),i.va};
    return {};
}
std::optional<std::vector<Arg>> args(const Xbe& x,const Analysis& a,std::size_t index,unsigned count){
    if(index<count)return {};
    const auto& call=a.instructions[index];auto sec=x.section(call.va);
    if(!sec||!sec->executable()||!sec->preloaded()||call.size!=5)return {};
    auto raw=x.read(call.va,5);if(!raw||(*raw)[0]!=0xe8)return {};
    std::vector<Arg> v;auto next=call.va;
    for(unsigned k=1;k<=count;++k){
        auto& p=a.instructions[index-k];
        if(std::uint64_t(p.va)+p.size!=next||x.section(p.va)!=sec)return {};
        auto arg=push(x,p);if(!arg)return {};v.push_back(*arg);next=p.va;
    }
    if(next==x.entry()||!a.covers(next,call.va+5-next))return {};
    for(auto va=next;va<call.va+5;++va)if(!a.incoming(va).empty())return {};
    return v;
}
}
std::optional<SurfaceCost> surface_cost(const SurfaceLayout& l){
    auto f=xbox_pixel_format(l.format);auto s=samples(l.sample_mode);
    if(!f||!s||!l.width||!l.height||l.width>4096||l.height>4096||
        !align_ok(l.row_alignment)||!align_ok(l.height_alignment)||!align_ok(l.allocation_alignment))return {};
    auto row=aligned(std::uint64_t(l.width)*f->bytes*s->first,l.row_alignment);
    if(l.pitch&&(*l.pitch<row||*l.pitch%l.row_alignment))return {};
    auto pitch=l.pitch?std::uint64_t(*l.pitch):row;
    auto rows=aligned(std::uint64_t(l.height)*s->second,l.height_alignment);
    return SurfaceCost{pitch,rows,aligned(pitch*rows,l.allocation_alignment)};
}
std::optional<DisplayCost> display_cost(const DisplayBudget& d){
    auto f=xbox_pixel_format(d.color.format);auto color=surface_cost(d.color);
    if(!f||f->role!=SurfaceRole::color||!color||d.backbuffers>3)return {};
    DisplayCost r;r.color_bytes=color->bytes*std::max(1u,d.backbuffers);r.known_bytes=r.color_bytes;
    if(d.auto_depth&&!*d.auto_depth)r.depth_bytes=0;
    else if(d.auto_depth&&*d.auto_depth&&d.depth_format){
        auto df=xbox_pixel_format(*d.depth_format);auto depth=d.color;depth.format=*d.depth_format;depth.pitch.reset();
        if(df&&df->role==SurfaceRole::depth)if(auto c=surface_cost(depth)){r.depth_bytes=c->bytes;r.known_bytes+=c->bytes;}
    }
    return r;
}
SurfacePeak surface_peak(std::span<const SurfaceInterval> list){
    if(list.size()>4096)throw Error("Surface lifetime budget exceeded");
    std::map<std::uint32_t,SurfaceInterval> unique;
    for(auto& r:list){
        if(!r.identity||r.first>=r.last||(r.bytes&&(!*r.bytes||*r.bytes>0x100000000ull)))throw Error("Invalid surface interval");
        auto [i,added]=unique.emplace(r.identity,r);if(!added&&i->second!=r)throw Error("Conflicting allocation identity");
    }
    std::map<std::uint32_t,std::pair<std::int64_t,int>> changes;
    for(auto& [id,r]:unique){(void)id;auto n=static_cast<std::int64_t>(r.bytes.value_or(0));int u=r.bytes?0:1;
        changes[r.first].first+=n;changes[r.last].first-=n;changes[r.first].second+=u;changes[r.last].second-=u;}
    SurfacePeak out;std::int64_t live=0;int unknown=0;
    for(auto& [stage,delta]:changes){(void)stage;live+=delta.first;unknown+=delta.second;
        out.known_peak_bytes=std::max(out.known_peak_bytes,static_cast<std::uint64_t>(live));
        out.unknown_peak_allocations=std::max(out.unknown_peak_allocations,static_cast<std::uint32_t>(unknown));}
    return out;
}
std::optional<TextureCost> texture_cost(std::uint32_t w,std::uint32_t h,std::uint32_t format,std::uint32_t levels){
    if(!w||!h||w>4096||h>4096)return {};
    // Power-of-two textures only for the modeled mipmapped/swizzled path.
    if((w&(w-1))||(h&(h-1)))return {};
    std::uint32_t full=1;for(auto n=std::max(w,h);n>1;n/=2)++full;
    if(!levels)levels=full;
    if(levels>full)return {};
    unsigned block=0,bpp=0;
    if(format==0x0c)block=8;
    else if(format==0x0e||format==0x0f)block=16;
    else switch(format){
        case 0x00:case 0x01:case 0x0b:case 0x19:bpp=1;break;
        case 0x02:case 0x03:case 0x04:case 0x05:bpp=2;break;
        case 0x06:case 0x07:bpp=4;break;
        default:return {};
    }
    std::uint64_t total=0;
    for(std::uint32_t i=0;i<levels;++i){
        total+=block?std::uint64_t((w+3)/4)*((h+3)/4)*block:std::uint64_t(w)*h*bpp;
        w=std::max(1u,w/2);h=std::max(1u,h/2);
    }
    return TextureCost{levels,total};
}
GraphicsResearch discover_graphics(const Xbe& x,const SymbolScan& scan,const Limits& limits,std::stop_token stop){
    if(scan.source!=x.hash()||scan.symbols.size()>65536)throw Error("Graphics symbol identity differs");
    GraphicsResearch r;r.source=x.hash();auto a=analyze(x,limits,stop);
    r.incomplete=a.ambiguous||a.budget_exhausted||!x.imports_resolved();r.cancelled=a.cancelled;
    // Exact known kernel calls are external, not unknown graphics
    // dispatch. Other unresolved paths remain explicit blockers.
    for(auto& issue:a.issues){
        auto i=a.instruction(issue.va);auto b=x.read(issue.va,6);
        if(issue.kind!=IssueKind::unresolved_transfer||!i||i->flow!=Flow::call||i->size!=6||
            !b||(*b)[0]!=0xff||(*b)[1]!=0x15||
            !std::any_of(x.imports().begin(),x.imports().end(),[&](auto k){auto s=x.section(k.slot);return k.slot==u32(*b,2)&&s&&s->preloaded()&&x.read(k.slot,4);}))r.incomplete=true;
    }
    std::map<std::uint32_t,std::set<Api>> targets;
    for(auto& s:scan.symbols){
        if(stop.stop_requested()){r.cancelled=true;return r;}
        targets[s.va].insert(api(s));if(api(s)==Api::unknown&&related(s.name))++r.unsupported_symbols;
    }
    std::map<std::uint32_t,Api> valid;
    for(auto& [va,kinds]:targets){
        if(kinds.size()==1&&*kinds.begin()!=Api::unknown&&a.instruction(va))valid.emplace(va,*kinds.begin());
        else if(std::any_of(kinds.begin(),kinds.end(),[](auto k){return k!=Api::unknown;}))++r.unsupported_symbols;
    }
    struct Use{Api kind;std::uint32_t call;std::vector<Arg> arguments;};
    std::vector<Use> uses;
    for(std::size_t i=0;i<a.instructions.size();++i){
        if(stop.stop_requested()){r.cancelled=true;break;}
        auto& ins=a.instructions[i];if(ins.flow!=Flow::call||!ins.target)continue;
        auto f=valid.find(*ins.target);if(f==valid.end())continue;
        auto kind=f->second;auto v=args(x,a,i,kind==Api::texture?7:kind==Api::create?4:(kind==Api::bind||kind==Api::texture_bind)?2:kind==Api::copy?5:1);
        if(!v){++r.unresolved_named_calls;continue;}
        if(kind==Api::create||kind==Api::texture){
            auto& p=*v;auto output=kind==Api::texture?6u:3u;
            if(std::any_of(p.begin(),p.end(),[](auto z){return z.indirect;})||!slot(x,p[output].value)||
                !p[0].value||!p[1].value||p[0].value>4096||p[1].value>4096){++r.unresolved_named_calls;continue;}
            if(r.origins.size()>=256){r.truncated=true;break;}
            SurfaceOrigin o;o.call_va=ins.va;o.target=*ins.target;o.output_slot=p[output].value;
            o.width=p[0].value;o.height=p[1].value;o.texture=kind==Api::texture;
            o.format=p[o.texture?4:2].value;
            if(o.texture){
                o.levels=p[2].value;o.usage=p[3].value;o.pool=p[5].value;
                if(auto cost=texture_cost(o.width,o.height,o.format,o.levels))o.nominal_bytes=cost->bytes;
            }else if(auto f2=xbox_pixel_format(o.format))o.nominal_bytes=std::uint64_t(o.width)*o.height*f2->bytes;
            r.origins.push_back(std::move(o));
        }else{
            if(uses.size()>=2048){r.truncated=true;break;}
            uses.push_back({kind,ins.va,std::move(*v)});
        }
    }
    std::map<std::uint32_t,unsigned> counts;for(auto& o:r.origins)++counts[o.output_slot];
    for(auto& u:uses)if(u.kind==Api::bind){
        auto& p=u.arguments;
        r.bindings.push_back({u.call,p[0].indirect?p[0].value:0,p[1].indirect?p[1].value:0,
            !p[1].indirect&&p[1].value==0,!p[1].indirect&&p[1].value!=0});
    }
    for(auto& o:r.origins){
        if(stop.stop_requested()){r.cancelled=true;break;}
        o.ambiguous_slot=counts[o.output_slot]!=1;std::set<std::uint32_t> recognized;
        // References are only slot relationships; no ordering or ownership.
        auto add=[&](const Use& u,unsigned idx,std::vector<std::uint32_t>& dest){
            auto arg=u.arguments[idx];if(arg.indirect&&arg.value==o.output_slot){dest.push_back(u.call);recognized.insert(arg.va);}
        };
        for(auto& u:uses){
            if(u.kind==Api::bind){add(u,0,o.color_bindings);add(u,1,o.depth_bindings);}
            if(u.kind==Api::copy){add(u,0,o.copy_sources);add(u,3,o.copy_destinations);}
            if(u.kind==Api::release)add(u,0,o.releases);
            if(u.kind==Api::texture_bind&&o.texture)add(u,1,o.texture_bindings);
        }
        for(auto ref:a.incoming(o.output_slot)){
            auto ins=a.instruction(ref.from);
            // Exclude only the exact creation-output PUSH immediately within
            // its own four-argument sequence, never arbitrary equal literals.
            bool origin=false;
            if(ins&&ref.kind==RefKind::address_literal&&ref.from<o.call_va&&o.call_va-ref.from<=(o.texture?35u:20u)){
                auto call=std::lower_bound(a.instructions.begin(),a.instructions.end(),o.call_va,[](auto& i,auto v){return i.va<v;});
                if(call!=a.instructions.end()&&call->va==o.call_va){
                    auto p=args(x,a,static_cast<std::size_t>(call-a.instructions.begin()),o.texture?7u:4u);
                    origin=p&&(*p)[o.texture?6u:3u].va==ref.from;
                }
            }
            if(!origin&&!recognized.contains(ref.from))++o.other_decoded_references;
        }
    }
    r.incomplete=r.incomplete||r.cancelled||r.truncated||r.unresolved_named_calls||r.unsupported_symbols;return r;
}
std::string graphics_research_json(const GraphicsResearch& r){
    std::ostringstream o;o<<"{\"schema\":\"xbetune-native-graphics-research-v1\",\"source_sha256\":\""<<hex(r.source)
        <<"\",\"incomplete\":"<<(r.incomplete?"true":"false")<<",\"cancelled\":"<<(r.cancelled?"true":"false")
        <<",\"truncated\":"<<(r.truncated?"true":"false")<<",\"unresolved_named_calls\":"<<r.unresolved_named_calls
        <<",\"unsupported_symbols\":"<<r.unsupported_symbols<<",\"lifetime_verified\":false,\"physical_memory_measured\":false,\"resize_authorized\":false,\"origins\":[";
    auto arr=[&](const auto& v){o<<'[';bool comma=false;for(auto n:v){if(comma)o<<',';comma=true;o<<n;}o<<']';};
    bool comma=false;for(auto& s:r.origins){
        if(comma)o<<',';comma=true;o<<"{\"call_va\":"<<s.call_va<<",\"output_slot\":"<<s.output_slot<<",\"width\":"<<s.width
        <<",\"height\":"<<s.height<<",\"format\":"<<s.format<<",\"nominal_pixel_bytes\":";
        if(s.nominal_bytes)o<<*s.nominal_bytes;else o<<"null";
        if(s.texture){o<<",\"texture\":true,\"levels_requested\":"<<s.levels<<",\"usage\":"<<s.usage<<",\"pool\":"<<s.pool<<",\"texture_binding_calls\":";arr(s.texture_bindings);}
        o<<",\"ambiguous_slot\":"<<(s.ambiguous_slot?"true":"false")<<",\"other_decoded_references\":"<<s.other_decoded_references
        <<",\"color_binding_calls\":";arr(s.color_bindings);o<<",\"depth_binding_calls\":";arr(s.depth_bindings);
        o<<",\"copy_source_calls\":";arr(s.copy_sources);o<<",\"copy_destination_calls\":";arr(s.copy_destinations);o<<",\"release_calls\":";arr(s.releases);o<<'}';
    }
    o<<"],\"bindings\":[";comma=false;
    for(auto& b:r.bindings){if(comma)o<<',';comma=true;o<<"{\"call_va\":"<<b.call_va<<",\"color_slot\":"<<b.color_slot
        <<",\"depth_slot\":"<<b.depth_slot<<",\"null_depth\":"<<(b.null_depth?"true":"false")<<",\"depth_unknown\":"<<(b.depth_unknown?"true":"false")<<'}';}
    o<<"]}";return o.str();
}
}
