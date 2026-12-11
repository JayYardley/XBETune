#include "xbt/device_request.hpp"
#include <algorithm>
#include <map>
#include <set>
#include <sstream>
namespace xbt {
namespace {
struct Api{std::string name;unsigned argc{},index{};bool operator==(const Api&)const=default;};
std::optional<Api> api(const SymbolMatch& s){
    if(s.library!="D3D8")return {};
    auto n=std::string_view(s.name);auto suffix=n.rfind('_');
    if(suffix!=n.npos&&n.size()-suffix==5&&std::all_of(n.begin()+static_cast<std::ptrdiff_t>(suffix+1),n.end(),[](char c){return c>='0'&&c<='9';}))n=n.substr(0,suffix);
    if(n=="Direct3D_CreateDevice")return Api{std::string(n),6,4};
    if(n=="Direct3D_CreateDevice_16")return Api{std::string(n),4,3};
    if(n=="Direct3D_CreateDevice_4"||n=="D3DDevice_Reset")return Api{std::string(n),1,0};
    return {};
}
bool related(std::string_view n){return n.find("CreateDevice")!=n.npos||n.find("D3DDevice_Reset")!=n.npos;}
struct Address {ParameterBase base;std::int64_t displacement;};
std::int64_t signed8(std::uint8_t v){return v<128?v:std::int64_t(v)-256;}
std::int64_t signed32(std::uint32_t v){return v<=0x7fffffffu?v:std::int64_t(v)-0x100000000ll;}
bool global(const Xbe& x,std::uint32_t va,std::size_t n){
    auto s=x.section(va);return va%4==0&&s&&!s->executable()&&s->preloaded()&&(s->flags&1)&&x.read(va,n)&&
        x.section(va+static_cast<std::uint32_t>(n)-1)==s&&
        std::none_of(x.imports().begin(),x.imports().end(),[&](auto k){return k.slot>=va&&std::uint64_t(k.slot)-va<n;});
}
std::optional<Address> memory_operand(View b,std::size_t end,std::uint8_t reg){
    // Only exact unprefixed absolute, EBP and ESP forms; no index register.
    if(end<2||end>b.size())return {};
    auto m=b[1];if(((m>>3)&7)!=reg)return {};
    if(m==static_cast<unsigned>(0x05|(reg<<3))&&end==6)return Address{ParameterBase::absolute,u32(b,2)};
    if(m==static_cast<unsigned>(0x45|(reg<<3))&&end==3)return Address{ParameterBase::frame,signed8(b[2])};
    if(m==static_cast<unsigned>(0x85|(reg<<3))&&end==6)return Address{ParameterBase::frame,signed32(u32(b,2))};
    if(m==static_cast<unsigned>(0x04|(reg<<3))&&end==3&&b[2]==0x24)return Address{ParameterBase::stack,0};
    if(m==static_cast<unsigned>(0x44|(reg<<3))&&end==4&&b[2]==0x24)return Address{ParameterBase::stack,signed8(b[3])};
    if(m==static_cast<unsigned>(0x84|(reg<<3))&&end==7&&b[2]==0x24)return Address{ParameterBase::stack,signed32(u32(b,3))};
    return {};
}
struct Store{Address addr;std::uint32_t value;};
std::optional<Store> store(const Xbe& x,const Instruction& i){
    auto b=x.read(i.va,i.size);
    if(!b||i.flow!=Flow::normal||i.size<6||(*b)[0]!=0xc7||i.imm_size!=4||i.imm_offset+4!=i.size)return {};
    auto a=memory_operand(*b,i.imm_offset,0);if(!a)return {};
    return Store{*a,u32(*b,i.imm_offset)};
}
bool ordinary_push(View b){
    return (b.size()==5&&b[0]==0x68)||(b.size()==2&&b[0]==0x6a)||(b.size()==1&&b[0]>=0x50&&b[0]<=0x57&&b[0]!=0x54);
}
std::optional<std::uint32_t> field(const DeviceRequest& r,std::uint32_t offset){
    for(auto& f:r.fields)if(f.offset==offset)return f.value;
    return {};
}
std::optional<DisplayBudget> budget(const DeviceRequest& r){
    auto w=field(r,0),h=field(r,4),f=field(r,8),n=field(r,12),aa=field(r,16),z=field(r,32);
    if(!w||!h||!f||!n||!aa)return {};
    DisplayBudget b;b.color.width=*w;b.color.height=*h;b.color.format=*f;b.color.sample_mode=*aa;b.backbuffers=*n;
    if(z&&*z<=1)b.auto_depth=*z!=0;
    b.depth_format=field(r,36);return b;
}
bool clear(const Xbe& x,const Analysis& a,const Instruction& i,const Section* s){
    if(i.va==x.entry()||x.section(i.va)!=s||!a.covers(i.va,i.size))return false;
    for(std::uint32_t j=0;j<i.size;++j)if(!a.incoming(i.va+j).empty())return false;
    return true;
}
std::optional<DeviceRequest> recover(const Xbe& x,const Analysis& a,std::size_t index,const Api& api){
    auto& call=a.instructions[index];auto s=x.section(call.va);auto b=x.read(call.va,call.size);
    if(!s||!s->preloaded()||!s->executable()||!b||call.size!=5||(*b)[0]!=0xe8||!clear(x,a,call,s))return {};
    std::size_t i=index;auto next=call.va;
    auto previous=[&]()->const Instruction*{
        if(!i)return nullptr;auto& p=a.instructions[i-1];
        if(std::uint64_t(p.va)+p.size!=next||p.flow!=Flow::normal||!clear(x,a,p,s))return nullptr;
        --i;next=p.va;return &p;
    };
    std::optional<Address> location;
    for(unsigned arg=0;arg<api.argc;++arg){
        auto p=previous();if(!p)return {};auto pb=x.read(p->va,p->size);if(!pb||!ordinary_push(*pb))return {};
        if(arg!=api.index)continue;
        if(p->size==5&&(*pb)[0]==0x68){location=Address{ParameterBase::absolute,u32(*pb,1)};}
        else if(p->size==1){
            auto reg=static_cast<std::uint8_t>((*pb)[0]-0x50);auto lea=previous();if(!lea)return {};
            auto lb=x.read(lea->va,lea->size);if(!lb||(*lb)[0]!=0x8d)return {};
            location=memory_operand(*lb,lb->size(),reg);if(!location)return {};
            // LEA is evaluated after the earlier right-to-left pushes.
            if(location->base==ParameterBase::stack)location->displacement-=4*static_cast<std::int64_t>(api.argc-1-arg);
        }else return {};
    }
    if(!location||location->displacement%4)return {};
    if(location->base==ParameterBase::absolute){
        if(location->displacement<0||location->displacement>0xffffffcbu||!global(x,static_cast<std::uint32_t>(location->displacement),52))return {};
    }else if(location->displacement < -65536||location->displacement>65536)return {};
    DeviceRequest r;r.call_va=call.va;r.target=*call.target;r.api=api.name;r.base=location->base;r.location=location->displacement;
    std::map<std::uint32_t,DisplayField> fields;
    // Only contiguous immediate stores immediately before the arguments.
    // Stop at any other instruction or alternate entry; no guessing
    // initial values from disk, earlier calls, or unknown register writes.
    for(unsigned count=0;count<32;++count){
        auto p=previous();if(!p)break;auto v=store(x,*p);if(!v||v->addr.base!=location->base)break;
        auto offset=v->addr.displacement-location->displacement;
        if(offset<0||offset>48||offset%4)break;
        auto k=static_cast<std::uint32_t>(offset);
        if(!fields.emplace(k,DisplayField{k,v->value,p->va}).second)return {};
    }
    if(!fields.contains(0)||!fields.contains(4)||fields.size()<4)return {};
    for(auto& [offset,f]:fields){(void)offset;r.fields.push_back(f);}
    auto w=field(r,0),h=field(r,4);
    if(!w||!h||!*w||!*h||*w>4096||*h>4096)return {};
    r.complete_fields=fields.size()==13;
    if(auto d=budget(r))r.budget=display_cost(*d);
    if(!r.complete_fields)r.warnings.push_back("Missing fields remain unknown");
    if(!r.budget||!r.budget->depth_bytes)r.warnings.push_back("Incomplete color/depth storage model");
    if(auto f=field(r,40);f&&((*f&0x60)==0x60))r.warnings.push_back("Conflicting interlaced/progressive flags");
    r.warnings.push_back("Static request only; actual raster, creation result and all consumers unverified");
    return r;
}
const char* name(ParameterBase b){return b==ParameterBase::absolute?"absolute":b==ParameterBase::frame?"ebp":"esp";}
}
DeviceResearch discover_device_requests(const Xbe& x,const SymbolScan& scan,const Limits& limits,std::stop_token stop){
    if(scan.source!=x.hash()||scan.symbols.size()>65536)throw Error("Device symbol identity differs");
    DeviceResearch r;r.source=x.hash();auto a=analyze(x,limits,stop);r.cancelled=a.cancelled;
    r.incomplete=a.ambiguous||a.budget_exhausted||!x.imports_resolved();
    // An exact, mapped FF 15 kernel import is a known external call,
    // not an unknown game-side dispatch. Retain every other decode issue.
    for(auto& issue:a.issues){
        auto i=a.instruction(issue.va);auto b=x.read(issue.va,6);
        if(issue.kind!=IssueKind::unresolved_transfer||!i||i->flow!=Flow::call||i->size!=6||
            !b||(*b)[0]!=0xff||(*b)[1]!=0x15||
            !std::any_of(x.imports().begin(),x.imports().end(),[&](auto k){
                auto s=x.section(k.slot);return k.slot==u32(*b,2)&&s&&s->preloaded()&&x.read(k.slot,4);
            }))r.incomplete=true;
    }
    std::map<std::uint32_t,std::vector<std::optional<Api>>> symbols;
    for(auto& s:scan.symbols){
        if(stop.stop_requested()){r.cancelled=true;break;}
        symbols[s.va].push_back(api(s));if(related(s.name)&&!api(s))++r.unsupported_symbols;
    }
    std::map<std::uint32_t,Api> targets;
    for(auto& [va,rows]:symbols){
        auto known=std::find_if(rows.begin(),rows.end(),[](auto& p){return p.has_value();});
        if(known==rows.end())continue;
        if(!a.instruction(va)||std::any_of(rows.begin(),rows.end(),[&](auto& p){return p!=*known;})){++r.unsupported_symbols;continue;}
        targets.emplace(va,**known);
    }
    for(std::size_t i=0;i<a.instructions.size();++i){
        if(stop.stop_requested()){r.cancelled=true;break;}
        auto& ins=a.instructions[i];if(ins.flow!=Flow::call||!ins.target)continue;
        auto t=targets.find(*ins.target);if(t==targets.end())continue;
        auto found=recover(x,a,i,t->second);
        if(!found){++r.unresolved_calls;continue;}
        if(r.requests.size()>=128){r.truncated=true;break;}
        r.requests.push_back(std::move(*found));
    }
    r.incomplete=r.incomplete||r.cancelled||r.truncated||r.unresolved_calls||r.unsupported_symbols;return r;
}
std::vector<DisplayAlternative> display_alternatives(const DeviceRequest& r){
    std::vector<DisplayAlternative> result;
    auto d=budget(r);if(!d)return result;auto base=display_cost(*d);
    if(!base||!base->depth_bytes||!d->auto_depth)return result;
    auto add=[&](std::string label,DisplayBudget b,std::vector<std::string> blockers){
        auto c=display_cost(b);if(!c||!c->depth_bytes)return;
        blockers.push_back("Requires independently verified resource consumers and runtime compatibility");
        result.push_back({std::move(label),b.color.width,b.color.height,b.color.format,b.depth_format.value_or(0),
            b.backbuffers,b.color.sample_mode,c->known_bytes,static_cast<std::int64_t>(c->known_bytes)-static_cast<std::int64_t>(base->known_bytes),std::move(blockers)});
    };
    if(d->backbuffers>1){auto b=*d;--b.backbuffers;add("one-fewer-backbuffer",b,{"Check explicit backbuffer indices and presentation timing"});}
    if(d->color.sample_mode!=0x11){auto b=*d;b.color.sample_mode=0x11;add("no-multisampling",b,{"Check paired surfaces and resolves"});}
    auto f=xbox_pixel_format(d->color.format);
    if(f&&f->bytes==4){
        auto b=*d;b.color.format=(d->color.format==0x06||d->color.format==0x07)?0x05:0x11;
        std::vector<std::string> blockers{"Check pitch, copy/readback and dithering"};
        if(f->alpha)blockers.push_back("Alpha storage loss");
        add("16-bit-color",b,std::move(blockers));
    }
    if(*d->auto_depth&&d->depth_format){
        auto f2=xbox_pixel_format(*d->depth_format);
        if(f2&&f2->role==SurfaceRole::depth&&f2->bytes==4){
            auto b=*d;auto old=*d->depth_format;b.depth_format=old+2;
            add("16-bit-depth",b,{"Stencil storage loss; prove stencil consumers absent","Verify depth precision and representation"});
        }
    }
    if(d->color.width!=1280||d->color.height!=720){
        auto b=*d;b.color.width=1280;b.color.height=720;
        add("720p-request",b,{"No existing HD compositing path assumed","Verify scanout, viewports, projection and render targets"});
    }
    return result;
}
std::string device_research_json(const DeviceResearch& r){
    std::ostringstream o;o<<"{\"schema\":\"xbetune-native-device-requests-v1\",\"source_sha256\":\""<<hex(r.source)
        <<"\",\"incomplete\":"<<(r.incomplete?"true":"false")<<",\"cancelled\":"<<(r.cancelled?"true":"false")
        <<",\"truncated\":"<<(r.truncated?"true":"false")<<",\"unresolved_calls\":"<<r.unresolved_calls
        <<",\"unsupported_symbols\":"<<r.unsupported_symbols<<",\"physical_memory_measured\":false,\"resize_authorized\":false,\"requests\":[";
    auto strings=[&](const auto& v){o<<'[';bool c=false;for(auto& s:v){if(c)o<<',';c=true;o<<json_string(s);}o<<']';};
    bool comma=false;
    for(auto& q:r.requests){
        if(comma)o<<',';comma=true;o<<"{\"call_va\":"<<q.call_va<<",\"target\":"<<q.target<<",\"api\":"<<json_string(q.api)
            <<",\"base\":\""<<name(q.base)<<"\",\"location\":"<<q.location<<",\"complete_fields\":"<<(q.complete_fields?"true":"false")<<",\"fields\":[";
        bool c=false;for(auto& f:q.fields){if(c)o<<',';c=true;o<<"{\"offset\":"<<f.offset<<",\"value\":"<<f.value<<",\"writer_va\":"<<f.writer_va<<'}';}
        o<<"],\"known_backbuffer_depth_bytes\":";if(q.budget)o<<q.budget->known_bytes;else o<<"null";
        o<<",\"depth_bytes\":";if(q.budget&&q.budget->depth_bytes)o<<*q.budget->depth_bytes;else o<<"null";
        o<<",\"warnings\":";strings(q.warnings);o<<",\"alternatives\":[";
        c=false;for(auto& alt:display_alternatives(q)){
            if(c)o<<',';c=true;o<<"{\"name\":"<<json_string(alt.name)<<",\"width\":"<<alt.width<<",\"height\":"<<alt.height
                <<",\"color_format\":"<<alt.color_format<<",\"depth_format\":"<<alt.depth_format<<",\"backbuffers\":"<<alt.backbuffers
                <<",\"sample_mode\":"<<alt.sample_mode<<",\"nominal_bytes\":"<<alt.nominal_bytes<<",\"delta_bytes\":"<<alt.delta_bytes
                <<",\"blockers\":";strings(alt.blockers);o<<'}';
        }o<<"]}";
    }o<<"]}";return o.str();
}
}
