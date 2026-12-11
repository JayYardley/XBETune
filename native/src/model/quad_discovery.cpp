#include "xbt/model/quad_discovery.hpp"
#include <algorithm>
#include <bit>
#include <cmath>
#include <limits>
#include <set>
#include <stdexcept>
namespace xbt::model {
namespace {
void require(bool b,const char* msg){if(!b)throw std::invalid_argument(msg);}
std::uint32_t word(const std::vector<std::uint8_t>& b,std::size_t i){std::uint32_t v=0;for(unsigned k=0;k<4;++k)v|=std::uint32_t(b.at(i+k))<<(8*k);return v;}
std::optional<std::uint32_t> call(const DecodedSite& s){if(s.bytes.size()!=5||s.bytes[0]!=0xe8)return {};auto v=std::int64_t(s.va)+5+std::bit_cast<std::int32_t>(word(s.bytes,1));if(v<0||v>UINT32_MAX)return {};return static_cast<std::uint32_t>(v);}
std::optional<std::uint32_t> push(const DecodedSite& s){auto& b=s.bytes;if(b.size()==5&&b[0]==0x68)return word(b,1);if(b.size()==2&&b[0]==0x6a&&b[1]<128)return b[1];return {};}
float real(std::uint32_t b){auto f=std::bit_cast<float>(b);require(std::isfinite(f)&&std::fpclassify(f)!=FP_SUBNORMAL,"Invalid vertex float");return f;}
std::uint32_t encode(double d){require(std::isfinite(d)&&std::abs(d)<=8192,"Vertex result out of bounds");auto f=static_cast<float>(d);require(std::fpclassify(f)!=FP_SUBNORMAL&&(d==0||f!=0),"Vertex underflow");return std::bit_cast<std::uint32_t>(f);}
bool contiguous(std::span<const DecodedSite> s){
    for(std::size_t i=1;i<s.size();++i)if(std::uint64_t(s[i-1].va)+s[i-1].bytes.size()!=s[i].va)return false;
    return true;
}
// Exact ESP-relative C7 /0 with no index and a nonnegative offset.
std::optional<QuadStore> stack_store(const DecodedSite& s){
    const auto& b=s.bytes;std::uint32_t offset=0;unsigned imm=0;
    if(b.size()==7&&b[0]==0xc7&&b[1]==0x04&&b[2]==0x24){imm=3;}
    else if(b.size()==8&&b[0]==0xc7&&b[1]==0x44&&b[2]==0x24&&b[3]<128){offset=b[3];imm=4;}
    else if(b.size()==11&&b[0]==0xc7&&b[1]==0x84&&b[2]==0x24){offset=word(b,3);imm=7;}
    else return {};
    if(offset>=96||offset%4)return {};
    return QuadStore{s.va,offset,word(b,imm),static_cast<std::uint8_t>(imm)};
}
bool stack_adjust(const DecodedSite& s,bool reserve){
    const auto& b=s.bytes;const auto mod=reserve?0xec:0xc4;
    return (b.size()==3&&b[0]==0x83&&b[1]==mod&&b[2]==96)||
           (b.size()==6&&b[0]==0x81&&b[1]==mod&&word(b,2)==96);
}
std::optional<QuadLead> recover_stack(std::span<const DecodedSite> s){
    // sub esp,96; push FVF; call shader; 24 stores; push stride;
    // lea eax,[esp+4]; push eax; push count; push primitive;
    // call draw; add esp,96. Conventional callee cleanup is reviewed.
    if(s.size()!=34||!contiguous(s)||!stack_adjust(s[0],true)||!stack_adjust(s[33],false)||
       push(s[1])!=0x104||push(s[27])!=24||s[28].bytes!=std::vector<std::uint8_t>{0x8d,0x44,0x24,4}||
       s[29].bytes!=std::vector<std::uint8_t>{0x50}||push(s[30])!=4||push(s[31])!=6)return {};
    QuadLead q;q.storage=QuadStorage::stack;q.shader_call=s[2].va;q.draw_call=s[32].va;
    for(auto& i:s)q.sequence.push_back(i.va);
    std::array<bool,24> seen{};
    for(unsigned i=3;i<27;++i){auto store=stack_store(s[i]);if(!store)return {};auto j=store->destination/4;if(seen[j])return {};seen[j]=true;q.stores[j]=*store;}
    return q;
}
// Full conventional frame: push ebp; mov ebp,esp; sub esp,N;
// shader setup, stores, draw, leave; ret. The frame must be private,
// and shader/draw must preserve EBP and clean up their arguments.
std::optional<QuadLead> recover_frame(std::span<const DecodedSite> s){
    if(s.size()!=37||!contiguous(s)||s[0].bytes!=std::vector<std::uint8_t>{0x55}||
       (s[1].bytes!=std::vector<std::uint8_t>{0x89,0xe5}&&s[1].bytes!=std::vector<std::uint8_t>{0x8b,0xec})||
       push(s[3])!=0x104||push(s[29])!=24||s[31].bytes!=std::vector<std::uint8_t>{0x50}||
       push(s[32])!=4||push(s[33])!=6||s[35].bytes!=std::vector<std::uint8_t>{0xc9}||s[36].bytes!=std::vector<std::uint8_t>{0xc3})return {};
    const auto& alloc=s[2].bytes;std::uint32_t frame=0;
    if(alloc.size()==3&&alloc[0]==0x83&&alloc[1]==0xec&&alloc[2]<128)frame=alloc[2];
    else if(alloc.size()==6&&alloc[0]==0x81&&alloc[1]==0xec)frame=word(alloc,2);
    else return {};
    if(frame<96||frame>4096||frame%4)return {};
    const auto& lea=s[30].bytes;std::int32_t base=0;
    if(lea.size()==3&&lea[0]==0x8d&&lea[1]==0x45)base=lea[2]<128?lea[2]:int(lea[2])-256;
    else if(lea.size()==6&&lea[0]==0x8d&&lea[1]==0x85)base=std::bit_cast<std::int32_t>(word(lea,2));
    else return {};
    if(base< -static_cast<std::int32_t>(frame)||base> -96||base%4)return {};
    QuadLead q;q.storage=QuadStorage::frame;q.frame_base=base;q.frame_bytes=frame;
    q.shader_call=s[4].va;q.draw_call=s[34].va;
    for(auto& i:s)q.sequence.push_back(i.va);
    std::array<bool,24> seen{};
    for(unsigned i=5;i<29;++i){
        auto& b=s[i].bytes;std::int32_t disp=0;unsigned imm=0;
        if(b.size()==7&&b[0]==0xc7&&b[1]==0x45){disp=b[2]<128?b[2]:int(b[2])-256;imm=3;}
        else if(b.size()==10&&b[0]==0xc7&&b[1]==0x85){disp=std::bit_cast<std::int32_t>(word(b,2));imm=6;}
        else return {};
        auto offset=std::int64_t(disp)-base;
        if(offset<0||offset>=96||offset%4)return {};
        auto j=static_cast<unsigned>(offset/4);if(seen[j])return {};seen[j]=true;
        q.stores[j]={s[i].va,static_cast<std::uint32_t>(offset),word(b,imm),static_cast<std::uint8_t>(imm)};
    }
    return q;
}
std::optional<QuadLead> recover(std::span<const DecodedSite> s){
    // push FVF; call shader; 24 stores; push stride, ptr, count,
    // primitive; call draw. No intervening branches or instructions.
    if(s.size()!=31||push(s[0])!=0x104||push(s[26])!=24||push(s[28])!=4||push(s[29])!=6)return {};
    auto base=push(s[27]);if(!base||!*base||*base%4||*base>UINT32_MAX-95)return {};
    for(std::size_t i=1;i<s.size();++i)if(std::uint64_t(s[i-1].va)+s[i-1].bytes.size()!=s[i].va)return {};
    QuadLead q;q.shader_call=s[1].va;q.draw_call=s[30].va;q.buffer=*base;
    for(auto& i:s)q.sequence.push_back(i.va);
    std::array<bool,24> seen{};
    for(unsigned i=2;i<26;++i){auto& b=s[i].bytes;if(b.size()!=10||b[0]!=0xc7||b[1]!=0x05)return {};auto dst=word(b,2);if(dst<*base||dst-*base>=96||(dst-*base)%4)return {};auto j=(dst-*base)/4;if(seen[j])return {};seen[j]=true;q.stores[j]={s[i].va,dst,word(b,6)};}
    return q;
}
}
QuadDiscovery discover_quads(std::span<const DecodedSite> s,std::uint32_t shader,std::uint32_t draw){
    require(shader&&draw&&shader!=draw&&s.size()<=1000000,"Invalid discovery input");QuadDiscovery r;std::uint64_t end=0;
    for(std::size_t i=0;i<s.size();++i){auto& v=s[i];require(v.va>=end&&v.va&&!v.bytes.empty()&&v.bytes.size()<=15&&std::uint64_t(v.va)+v.bytes.size()<=UINT32_MAX,"Unsorted or overlapping instruction input");end=std::uint64_t(v.va)+v.bytes.size();if(call(v)!=draw)continue;
        std::optional<QuadLead> q;
        if(i>=34&&i+2<s.size()&&call(s[i-30])==shader)q=recover_frame(s.subspan(i-34,37));
        if(!q&&i>=32&&i+1<s.size()&&call(s[i-30])==shader)q=recover_stack(s.subspan(i-32,34));
        if(!q&&i>=30&&call(s[i-29])==shader)q=recover(s.subspan(i-30,31));
        if(!q){++r.unresolved_draws;continue;}require(r.leads.size()<256,"Quad lead budget exceeded");r.leads.push_back(std::move(*q));}
    return r;
}
std::vector<QuadEdit> plan_quad(const QuadLead& q,const QuadReview& r){
    require(r.position==Convention::edge||r.position==Convention::center_index,"Unknown position convention");require(r.uv==UvKind::normalized||r.uv==UvKind::linear,"Unknown UV convention");
    (void)texel_step(r.source_texture);(void)texel_step(r.target_texture);(void)project(r.source,{0,0});(void)project(r.target,{0,0});
    const bool stack=q.storage==QuadStorage::stack,frame=q.storage==QuadStorage::frame;
    require(frame?(q.buffer==0&&q.frame_bytes>=96&&q.frame_bytes<=4096&&q.frame_bytes%4==0&&q.frame_base>=-static_cast<std::int32_t>(q.frame_bytes)&&q.frame_base<=-96&&q.frame_base%4==0&&q.sequence.size()==37&&q.shader_call==q.sequence[4]&&q.draw_call==q.sequence[34]):
        stack?(q.buffer==0&&q.sequence.size()==34&&q.shader_call==q.sequence[2]&&q.draw_call==q.sequence[32]):
        (q.storage==QuadStorage::absolute&&q.buffer&&q.buffer%4==0&&q.buffer<=UINT32_MAX-95&&q.sequence.size()==31&&q.shader_call==q.sequence[1]&&q.draw_call==q.sequence[30]),"Invalid lead shape");
    require(frame||(!q.frame_base&&!q.frame_bytes),"Unexpected frame metadata");
    require(q.sequence.front()!=0&&std::adjacent_find(q.sequence.begin(),q.sequence.end(),
        [](auto a,auto b){return a>=b;})==q.sequence.end(),"Invalid lead instruction order");
    const auto first=q.sequence.begin()+(frame?5:stack?3:2),last=first+24;
    std::set<std::uint32_t> addresses;std::array<float,24> f{};for(unsigned i=0;i<24;++i){auto& s=q.stores[i];require(s.destination==q.buffer+4*i&&addresses.insert(s.va).second&&std::find(first,last,s.va)!=last&&(frame?(s.immediate_offset==3||s.immediate_offset==6):stack?(s.immediate_offset==3||s.immediate_offset==4||s.immediate_offset==7):s.immediate_offset==6),"Invalid vertex store");f[i]=real(s.bits);}
    auto rectangle=[](const auto& v,unsigned x,unsigned y){return v[x]<v[x+6]&&v[y]<v[y+12]&&v[x]==v[x+12]&&v[x+6]==v[x+18]&&v[y]==v[y+6]&&v[y+12]==v[y+18];};
    require(rectangle(f,0,1)&&rectangle(f,4,5),"Not ordered rectangular quad");
    double d=r.position==Convention::center_index?.5:0.;double u=r.uv==UvKind::normalized?1.:r.source_texture.w,v=r.uv==UvKind::normalized?1.:r.source_texture.h;
    std::vector<QuadEdit> out;out.reserve(24);
    for(unsigned i=0;i<24;i+=6){require(f[i+2]==f[2]&&f[i+2]>=0&&f[i+2]<=1&&f[i+3]==1,"Unsupported depth or RHW");require(f[i]+d>=r.source.x&&f[i]+d<=r.source.x+r.source.w&&f[i+1]+d>=r.source.y&&f[i+1]+d<=r.source.y+r.source.h,"Position outside source viewport");require(f[i+4]>=0&&f[i+4]<=u&&f[i+5]>=0&&f[i+5]<=v,"UV outside reviewed texture");
        auto p=remap(r.source,r.target,{f[i],f[i+1]},r.position);auto uv=r.uv==UvKind::linear?map_texel({f[i+4],f[i+5]},r.source_texture,r.target_texture,Convention::edge):Point{f[i+4],f[i+5]};
        std::array<double,6> values{p.x,p.y,f[i+2],f[i+3],uv.x,uv.y};for(unsigned j=0;j<6;++j)out.push_back({q.stores[i+j],values[j]==f[i+j]?q.stores[i+j].bits:encode(values[j])});}
    // The actual executable stores floats. Distinct double results can round
    // to the same float at a large viewport origin, erasing a thin rectangle.
    // Validate the encoded geometry before any transaction can be constructed.
    std::array<float,24> rounded{};
    for(unsigned i=0;i<24;++i)rounded[i]=real(out[i].replacement);
    require(rectangle(rounded,0,1)&&rectangle(rounded,4,5),"Rounded quad collapses");
    return out;
}
}
