#include "xbt/model/tile.hpp"
#include <algorithm>
#include <array>
#include <map>
#include <set>
#include <stdexcept>
namespace xbt::model {
namespace {
constexpr std::array<unsigned,16> pitches{512,1024,1536,2048,2560,3072,3584,4096,5120,6144,7168,10240,12288,14336,20480,28672};
constexpr std::uint32_t alignment=16384;
void require(bool b){if(!b)throw std::invalid_argument("unsupported tile planning assumption");}
bool power(std::uint32_t n){return n&&!(n&(n-1));}
void valid(TileProfile p){require(power(p.height_alignment)&&p.height_alignment<=4096&&power(p.tag_bytes)&&p.tag_bytes<=4096&&power(p.tag_granularity)&&p.tag_granularity<=65536&&p.tag_capacity&&p.tag_capacity<=(1u<<24));}
std::uint64_t align(std::uint64_t v,std::uint32_t a){return (v+a-1)/a*a;}
std::uint64_t tags(std::uint64_t size,TileProfile p){return align((size+p.tag_bytes-1)/p.tag_bytes,p.tag_granularity);}
}
TileCost tile_cost(TileLayout l,TileProfile p){valid(p);require(l.width&&l.height&&l.width<=4096&&l.height<=4096&&(l.bytes_per_pixel==2||l.bytes_per_pixel==4)&&l.sample_x&&l.sample_x<=3&&l.sample_y&&l.sample_y<=3);auto row=l.width*l.bytes_per_pixel*l.sample_x;auto it=l.pitch?std::find(pitches.begin(),pitches.end(),*l.pitch):std::lower_bound(pitches.begin(),pitches.end(),row);require(it!=pitches.end()&&*it>=row);auto rows=align(l.height*l.sample_y,p.height_alignment),size=align(*it*rows,alignment);return {*it,static_cast<std::uint32_t>(rows),std::uint64_t(row)*l.height*l.sample_y,size,l.depth?tags(size,p):0};}
RegionBudget region_budget(std::span<const Region> list,std::uint32_t ram,TileProfile p){valid(p);require(list.size()<=256&&(ram==64||ram==128||ram==256));std::map<std::uint32_t,Region> unique;const auto cap=std::uint64_t(ram)*1048576;for(auto& r:list){require(r.identity&&r.slot<8&&r.size&&r.base%alignment==0&&r.size%alignment==0&&r.base<=cap&&r.size<=cap-r.base&&r.first<r.last&&std::find(pitches.begin(),pitches.end(),r.pitch)!=pitches.end()&&(!r.tag_start||*r.tag_start%p.tag_granularity==0));auto [it,added]=unique.emplace(r.identity,r);require(added||it->second==r);}RegionBudget out;std::vector<Region> rows;std::set<std::uint32_t> stages;auto count=[&](const Region& r){return r.tag_start?tags(r.size,p):0;};auto issue=[&](const char* type,std::uint32_t a,std::uint32_t b){out.issues.push_back(std::string(type)+":"+std::to_string(a)+":"+std::to_string(b));};for(auto& [id,r]:unique){(void)id;stages.insert(r.first);stages.insert(r.last);if(r.tag_start&&std::uint64_t(*r.tag_start)+count(r)>p.tag_capacity)issue("tag_capacity",r.identity,0);for(auto& q:rows){bool slot=r.slot==q.slot,physical=r.base<q.base+q.size&&q.base<r.base+r.size,tag=r.tag_start&&q.tag_start&&std::uint64_t(*r.tag_start)<std::uint64_t(*q.tag_start)+count(q)&&std::uint64_t(*q.tag_start)<std::uint64_t(*r.tag_start)+count(r);bool concurrent=r.first<q.last&&q.first<r.last;if(concurrent){if(slot)issue("slot_overlap",r.identity,q.identity);if(physical)issue("physical_overlap",r.identity,q.identity);if(tag)issue("tag_overlap",r.identity,q.identity);}else if(slot||physical||tag)out.requires_retirement_review=true;}rows.push_back(r);}for(auto s:stages){std::uint64_t b=0,t=0;std::uint32_t n=0;for(auto& r:rows)if(r.first<=s&&s<r.last){b+=r.size;t+=count(r);++n;}out.peak_bytes=std::max(out.peak_bytes,b);out.peak_tags=std::max(out.peak_tags,t);out.peak_regions=std::max(out.peak_regions,n);}return out;}
}
