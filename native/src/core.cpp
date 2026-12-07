#include "xbt/core.hpp"
#include <algorithm>
#include <fstream>
#include <numeric>
namespace xbt {
bool within(std::uint64_t a,std::uint64_t n,std::uint64_t limit)noexcept{return a<=limit&&n<=limit-a;}
View slice(View d,std::size_t o,std::size_t n){if(!within(o,n,d.size()))throw Error("Truncated binary range");return d.subspan(o,n);}
std::uint32_t u32(View d,std::size_t o){
    auto b=slice(d,o,4);return std::uint32_t(b[0])|(std::uint32_t(b[1])<<8)|(std::uint32_t(b[2])<<16)|(std::uint32_t(b[3])<<24);
}
std::uint16_t u16(View d,std::size_t o){auto b=slice(d,o,2);return static_cast<std::uint16_t>(std::uint32_t(b[0])|(std::uint32_t(b[1])<<8));}
Bytes load(const std::filesystem::path& p){
    if(!std::filesystem::is_regular_file(p))throw Error("Input must be a regular file");
    std::ifstream f(p,std::ios::binary|std::ios::ate);if(!f)throw Error("Cannot open input");
    auto n=f.tellg();if(n<0||static_cast<std::uint64_t>(n)>max_file)throw Error("Invalid or oversized input");
    Bytes b(static_cast<std::size_t>(n));f.seekg(0);
    if(!b.empty()&&!f.read(reinterpret_cast<char*>(b.data()),static_cast<std::streamsize>(b.size())))throw Error("Short read");
    if(f.peek()!=std::char_traits<char>::eof())throw Error("Input grew while reading");
    return b;
}
namespace {
std::string ascii(View b){std::string s;for(auto c:b){if(!c)break;s+=c>=32&&c<=126?static_cast<char>(c):'?';}return s;}
void utf8(std::string& s,std::uint32_t v){
    auto add=[&](std::uint32_t c){s+=static_cast<char>(c);};
    if(v<128)add(v);
    else if(v<2048){add(0xc0|(v>>6));add(0x80|(v&63));}
    else if(v<65536){add(0xe0|(v>>12));add(0x80|((v>>6)&63));add(0x80|(v&63));}
    else{add(0xf0|(v>>18));add(0x80|((v>>12)&63));add(0x80|((v>>6)&63));add(0x80|(v&63));}
}
std::string utf16(View b){
    std::string s;for(std::size_t i=0;i+1<b.size();i+=2){
        std::uint32_t v=u16(b,i);if(!v)break;
        if(v>=0xd800&&v<=0xdbff){
            auto w=i+3<b.size()?u16(b,i+2):0;
            if(w>=0xdc00&&w<=0xdfff){v=0x10000+((v-0xd800)<<10)+static_cast<std::uint32_t>(w-0xdc00);i+=2;}else v=0xfffd;
        }else if(v>=0xdc00&&v<=0xdfff)v=0xfffd;
        utf8(s,v);
    }return s;
}
Library lib(View b){return {ascii(b.first(8)),u16(b,8),u16(b,10),u16(b,12),u16(b,14)};}
}
Xbe Xbe::open(const std::filesystem::path& p){return Xbe(load(p));}
Xbe::Xbe(Bytes b):data_(std::move(b)){
    View d=data_;if(d.size()<0x178||d.size()>max_file||u32(d,0)!=0x48454258)throw Error("Invalid XBEH header");
    base_=u32(d,0x104);headers_=u32(d,0x108);image_size_=u32(d,0x10c);
    auto count=u32(d,0x11c),table=u32(d,0x120);
    if(headers_<0x178||headers_>d.size()||image_size_<headers_||
       !within(base_,image_size_,0x100000000ull)||!count||count>1024||
       table<base_||std::uint64_t(table)-base_<0x178||!within(std::uint64_t(table)-base_,std::uint64_t(count)*56,headers_))throw Error("Invalid image or section table");
    auto off=std::size_t(table-base_);
    for(std::uint32_t i=0;i<count;++i){
        auto h=off+std::size_t(i)*56;
        Section s{u32(d,h),u32(d,h+4),u32(d,h+8),u32(d,h+12),u32(d,h+16),h,{}};
        if(!s.vsize||s.va<std::uint64_t(base_)+headers_||!within(std::uint64_t(s.va)-base_,s.vsize,image_size_)||
           (s.rawsize&&(s.raw<headers_||!within(s.raw,s.rawsize,d.size()))))throw Error("Invalid section extent");
        auto name=u32(d,h+20);s.name="sec"+std::to_string(i);
        if(name>=base_&&name-base_<headers_){auto no=std::size_t(name-base_);s.name=ascii(d.subspan(no,std::min<std::size_t>(64,headers_-no)));}
        else warnings_.push_back("Section name outside headers");
        sections_.push_back(std::move(s));
    }
    va_index_.resize(count);std::iota(va_index_.begin(),va_index_.end(),0);
    std::sort(va_index_.begin(),va_index_.end(),[&](auto a,auto c){return sections_[a].va<sections_[c].va;});
    for(std::size_t i=1;i<va_index_.size();++i){auto& a=sections_[va_index_[i-1]];auto& c=sections_[va_index_[i]];if(std::uint64_t(a.va)+a.vsize>c.va)throw Error("Overlapping VA sections");}
    for(std::size_t i=0;i<sections_.size();++i)if(sections_[i].rawsize)raw_index_.push_back(i);
    std::sort(raw_index_.begin(),raw_index_.end(),[&](auto a,auto c){return sections_[a].raw<sections_[c].raw;});
    for(std::size_t i=1;i<raw_index_.size();++i){auto& a=sections_[raw_index_[i-1]];auto& c=sections_[raw_index_[i]];if(std::uint64_t(a.raw)+a.rawsize>c.raw)throw Error("Overlapping file sections");}
    struct Key{const char* name;std::uint32_t e,t;};
    constexpr Key keys[]={{"retail",0xa8fc57ab,0x5b6d40b6},{"debug",0x94859d4b,0xefb1f152},{"chihiro",0x40b5c16e,0x2290059d}};
    auto re=u32(d,0x128),rt=u32(d,0x158);entry_=re;thunk_=rt;unsigned candidates=0;
    for(auto k:keys){auto v=re^k.e;auto s=section(v);if(s&&s->executable()&&offset(v)){++candidates;entry_=v;thunk_=rt^k.t;build_=k.name;}}
    if(candidates!=1){build_="unknown";entry_=re;thunk_=rt;warnings_.push_back("No unique file-backed executable entry");}
    if(build_!="unknown"&&thunk_%4==0){
        for(std::uint32_t i=0;i<1024;++i){
            auto a=std::uint64_t(thunk_)+4*i;if(a>UINT32_MAX)break;
            auto v=read(static_cast<std::uint32_t>(a),4);if(!v)break;
            // Never cross a section/header boundary while walking thunks.
            if(!offset(thunk_,std::size_t(i+1)*4))break;
            auto w=u32(*v,0);if(!w){imports_resolved_=true;break;}
            if(!(w&0x80000000u))break;
            imports_.push_back({static_cast<std::uint32_t>(a),w&0x7fffffffu});
        }
    }
    if(!imports_resolved_){imports_.clear();warnings_.push_back("Unresolved kernel thunk table");}
    if(auto c=read(u32(d,0x118),0xb0);c&&u32(*c,0)>=0xb0)cert_=Certificate{u32(*c,8),u32(*c,0xa0),utf16(c->subspan(12,80))};
    else warnings_.push_back("Certificate unavailable");
    auto num=u32(d,0x160);
    if(num&&num<=64){if(auto r=read(u32(d,0x164),std::size_t(num)*16)){for(std::uint32_t i=0;i<num;++i)libs_.push_back(lib(r->subspan(i*16,16)));}else warnings_.push_back("Library array unavailable");}
    else if(num>64)warnings_.push_back("Library count exceeds limit");
    auto dedicated=[&](std::uint32_t va,const std::string& prefix)->std::optional<Library>{
        if(va<base_||!within(std::uint64_t(va)-base_,16,headers_))return {};
        auto r=read(va,16);if(!r)return {};auto l=lib(*r);if(!l.name.starts_with(prefix)||!l.build)return {};return l;
    };
    kernel_=dedicated(u32(d,0x168),"XBOXKRNL");xapi_=dedicated(u32(d,0x16c),"XAPI");hash_=sha256(d);
}
const Section* Xbe::section(std::uint32_t va)const noexcept{
    auto i=std::upper_bound(va_index_.begin(),va_index_.end(),va,[&](auto v,auto k){return v<sections_[k].va;});
    if(i==va_index_.begin())return nullptr;auto& s=sections_[*--i];return std::uint64_t(va)-s.va<s.vsize?&s:nullptr;
}
std::optional<std::size_t> Xbe::offset(std::uint32_t va,std::size_t n)const noexcept{
    if(!n)return {};
    if(va>=base_&&std::uint64_t(va)-base_<headers_){auto r=std::uint64_t(va)-base_;if(within(r,n,headers_))return static_cast<std::size_t>(r);return {};}
    auto s=section(va);if(!s)return {};auto r=std::uint64_t(va)-s->va;
    if(!within(r,n,std::min(s->vsize,s->rawsize)))return {};return static_cast<std::size_t>(s->raw+r);
}
std::optional<std::uint32_t> Xbe::address(std::size_t o,std::size_t n)const noexcept{
    if(!n)return {};if(o<headers_){if(within(o,n,headers_))return base_+static_cast<std::uint32_t>(o);return {};}
    auto i=std::upper_bound(raw_index_.begin(),raw_index_.end(),o,[&](auto v,auto k){return v<sections_[k].raw;});
    if(i==raw_index_.begin())return {};auto& s=sections_[*--i];auto r=o-s.raw;
    if(!within(r,n,std::min(s.vsize,s.rawsize)))return {};return s.va+static_cast<std::uint32_t>(r);
}
std::optional<View> Xbe::read(std::uint32_t va,std::size_t n)const noexcept{auto o=offset(va,n);if(!o)return {};return View(data_).subspan(*o,n);}
std::string json_string(const std::string& s){
    constexpr char h[]="0123456789abcdef";std::string out="\"";
    for(unsigned char c:s){if(c=='"'||c=='\\'){out+='\\';out+=static_cast<char>(c);}else if(c<32){out+="\\u00";out+=h[c>>4];out+=h[c&15];}else out+=static_cast<char>(c);}return out+'"';
}
}
