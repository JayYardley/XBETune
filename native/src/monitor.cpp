#include "xbt/monitor.hpp"
#include <algorithm>
#include <array>
#include <charconv>
#include <map>
#include <sstream>
namespace xbt {
namespace {
void require(bool b,const char* message){if(!b)throw Error(message);}
std::string lower(std::string_view s){
    std::string out(s);for(auto& c:out)if(c>='A'&&c<='Z')c=static_cast<char>(c+32);return out;
}
bool space(char c){return c==' '||c=='\t';}
std::uint32_t number(std::string_view s,int base){
    std::uint32_t n{};auto [p,e]=std::from_chars(s.data(),s.data()+s.size(),n,base);
    require(e==std::errc{}&&p==s.data()+s.size(),"Invalid monitor number");return n;
}
unsigned nibble(char c){
    if(c>='0'&&c<='9')return unsigned(c-'0');
    if(c>='a'&&c<='f')return unsigned(c-'a'+10);
    if(c>='A'&&c<='F')return unsigned(c-'A'+10);
    throw Error("Invalid monitor hexadecimal byte");
}
struct Poison{bool& failed;bool ok=false;~Poison(){if(!ok)failed=true;}};
}
bool local_ipv4(std::string_view host) noexcept{
    std::array<unsigned,4> a{};
    for(std::size_t i=0;i<a.size();++i){
        auto dot=host.find('.');if((i<3&&dot==std::string_view::npos)||(i==3&&dot!=std::string_view::npos))return false;
        auto v=host.substr(0,dot);if(v.empty()||v.size()>3||(v.size()>1&&v.front()=='0'))return false;
        auto [p,e]=std::from_chars(v.data(),v.data()+v.size(),a[i]);
        if(e!=std::errc{}||p!=v.data()+v.size()||a[i]>255)return false;
        if(i<3)host.remove_prefix(dot+1);
    }
    return a[0]==10||a[0]==127||(a[0]==192&&a[1]==168)||(a[0]==172&&a[1]>=16&&a[1]<=31);
}
std::string console_path(std::string_view path){
    require(!path.empty()&&path.size()<=1024,"Invalid console path length");
    for(unsigned char c:path)require(c>=32&&c<=126&&std::string_view("<>\"|?*/").find(static_cast<char>(c))==std::string_view::npos,"Unsafe console path");
    auto folded=lower(path);std::size_t start=0;
    if(folded.size()>3&&folded[0]>='a'&&folded[0]<='z'&&folded.substr(1,2)==":\\")start=3;
    else if(folded.starts_with("\\device\\cdrom0\\"))start=15;
    else if(folded.starts_with("\\device\\harddisk0\\partition")){
        constexpr std::string_view prefix="\\device\\harddisk0\\partition";
        auto end=folded.find('\\',prefix.size());
        require(end!=std::string::npos&&end>prefix.size()&&end-prefix.size()<=3,"Invalid device partition");
        (void)number(std::string_view(folded).substr(prefix.size(),end-prefix.size()),10);start=end+1;
    }else throw Error("Absolute Xbox path required");
    require(folded.ends_with(".xbe")&&start<path.size(),"Expected XBE path");
    auto rest=path.substr(start);
    for(;;){
        auto i=rest.find('\\');auto part=rest.substr(0,i);
        require(!part.empty()&&part!="."&&part!=".."&&part.find(':')==std::string_view::npos&&part.back()!=' '&&part.back()!='.',"Unsafe console path component");
        if(i==std::string_view::npos)break;rest.remove_prefix(i+1);
    }
    return std::string(path);
}
Monitor::Monitor(std::unique_ptr<MonitorTransport> io,std::chrono::milliseconds timeout,std::stop_token stop)
    :io_(std::move(io)),timeout_(timeout),stop_(stop){
    require(io_&&timeout_>std::chrono::milliseconds::zero()&&timeout_<=std::chrono::seconds(10),"Invalid monitor settings");
    auto [code,msg]=status(std::chrono::steady_clock::now()+timeout_);(void)msg;
    require(code==200||code==201,"Unexpected monitor greeting");
}
Bytes Monitor::exact(std::size_t n,Deadline end){
    require(!failed_&&n<=32u*1024u*1024u,"Monitor stream unavailable or read exceeds budget");
    Bytes out;out.reserve(n);
    while(out.size()<n){
        require(!stop_.stop_requested()&&std::chrono::steady_clock::now()<end,"Monitor cancelled or timed out");
        if(position_==buffer_.size()){
            buffer_.resize(8192);auto k=io_->read(buffer_,end,stop_);
            require(k>0&&k<=buffer_.size(),"Truncated monitor reply");buffer_.resize(k);position_=0;
        }
        auto k=std::min(n-out.size(),buffer_.size()-position_);
        out.insert(out.end(),buffer_.begin()+static_cast<std::ptrdiff_t>(position_),buffer_.begin()+static_cast<std::ptrdiff_t>(position_+k));position_+=k;
    }
    return out;
}
std::string Monitor::line(Deadline end){
    std::string s;
    for(std::size_t i=0;i<8192;++i){
        require(!failed_&&!stop_.stop_requested()&&std::chrono::steady_clock::now()<end,"Monitor cancelled or timed out");
        if(position_==buffer_.size()){
            buffer_.resize(8192);auto k=io_->read(buffer_,end,stop_);
            require(k>0&&k<=buffer_.size(),"Truncated monitor reply");buffer_.resize(k);position_=0;
        }
        auto c=buffer_[position_++];
        if(c=='\n'){
            require(!s.empty()&&s.back()=='\r',"Invalid monitor line framing");s.pop_back();return s;
        }
        require(c=='\r'||c=='\t'||(c>=32&&c<=126),"Invalid monitor line character");
        require(s.empty()||s.back()!='\r',"Invalid monitor carriage return");s+=static_cast<char>(c);
    }
    throw Error("Oversized monitor line");
}
std::pair<unsigned,std::string> Monitor::status(Deadline end){
    auto s=line(end);require(s.size()>=4&&s[3]=='-'&&std::all_of(s.begin(),s.begin()+3,[](char c){return c>='0'&&c<='9';}),"Invalid monitor status");
    return {number(std::string_view(s).substr(0,3),10),s.substr(4)};
}
void Monitor::send(std::string_view cmd,Deadline end){
    require(!failed_&&!stop_.stop_requested()&&std::chrono::steady_clock::now()<end,"Monitor stream unavailable");
    std::string wire(cmd);wire+="\r\n";io_->send(View(reinterpret_cast<const std::uint8_t*>(wire.data()),wire.size()),end,stop_);
}
std::vector<std::string> Monitor::query(std::string_view cmd){
    require(cmd=="walkmem"||cmd=="xbeinfo running","Unsupported monitor query");
    Poison guard{failed_};auto end=std::chrono::steady_clock::now()+timeout_;send(cmd,end);
    auto [code,msg]=status(end);std::vector<std::string> out;
    if(code==200){guard.ok=true;return {msg};}
    require(code==202,"Monitor query refused");
    std::size_t total=0;
    for(unsigned i=0;i<4096;++i){
        auto s=line(end);if(s=="."){guard.ok=true;return out;}
        total+=s.size();require(total<=1024u*1024u,"Monitor reply exceeds budget");out.push_back(std::move(s));
    }
    throw Error("Too many monitor lines");
}
std::string Monitor::running_image(){
    std::vector<std::string> paths;
    for(auto& row:query("xbeinfo running")){
        auto s=std::string_view(row);std::size_t p=0;
        while(p<s.size()){
            while(p<s.size()&&space(s[p]))++p;
            auto start=p;
            while(p<s.size()&&!space(s[p])&&s[p]!='=')++p;
            auto key=lower(s.substr(start,p-start));
            if(p==s.size())break;
            if(s[p]!='=')continue;
            ++p;std::string_view val;
            if(p<s.size()&&s[p]=='"'){
                auto close=s.find('"',++p);require(close!=std::string_view::npos,"Unclosed monitor path");
                val=s.substr(p,close-p);p=close+1;require(p==s.size()||space(s[p]),"Malformed monitor field");
                if(key=="name"||key=="launchpath")paths.push_back(console_path(val));
            }else{while(p<s.size()&&!space(s[p]))++p;}
        }
    }
    require(paths.size()==1,"Monitor must report one running XBE path");return paths.front();
}
std::vector<Region> Monitor::regions(){
    std::vector<Region> out;
    for(auto& row:query("walkmem")){
        std::istringstream in(row);std::string field;std::map<std::string,std::uint32_t> values;
        while(in>>field){
            auto pos=field.find('=');if(pos==std::string::npos)continue;
            auto key=lower(field.substr(0,pos));if(key!="base"&&key!="size"&&key!="protect")continue;
            auto val=std::string_view(field).substr(pos+1);
            require(val.starts_with("0x")||val.starts_with("0X"),"Invalid mapping number");
            require(values.emplace(key,number(val.substr(2),16)).second,"Duplicate mapping field");
        }
        if(values.size()!=3)continue;
        auto a=values["base"],n=values["size"];require(n&&within(a,n,0x100000000ull),"Invalid memory region");
        out.push_back({a,n,values["protect"]});
    }
    require(!out.empty(),"No recognized memory mappings");return out;
}
Bytes Monitor::memory(std::uint32_t va,std::size_t n,std::span<const Region> regions){
    require(va>=0x10000&&n>=1&&n<=64&&within(va,n,0x80000000ull),"Invalid title memory read");
    require(std::any_of(regions.begin(),regions.end(),[&](auto r){
        auto p=r.protect&255u;return va>=r.base&&within(std::uint64_t(va)-r.base,n,r.size)&&!(r.protect&0x100u)&&
            (p==2||p==4||p==8||p==0x20||p==0x40||p==0x80);
    }),"Address outside confirmed readable mapping");
    Poison guard{failed_};auto end=std::chrono::steady_clock::now()+timeout_;
    std::ostringstream cmd;cmd<<"getmem addr=0x"<<std::hex<<va<<" length=0x"<<n;send(cmd.str(),end);
    require(status(end).first==202,"Memory read refused");
    Bytes data;data.reserve(n);
    for(unsigned i=0;i<65;++i){
        auto s=line(end);
        if(s=="."){require(data.size()==n,"Short memory reply");guard.ok=true;return data;}
        std::string raw;for(char c:s)if(!space(c))raw+=c;
        require(!raw.empty()&&raw.size()%2==0&&raw.size()/2<=n-data.size(),"Oversized or malformed memory reply");
        for(std::size_t j=0;j<raw.size();j+=2)data.push_back(static_cast<std::uint8_t>(nibble(raw[j])*16+nibble(raw[j+1])));
    }
    throw Error("Too many memory reply lines");
}
Sha256 Monitor::running_hash(std::string_view expected,std::size_t n){
    auto path=console_path(expected);
    require(n&&n<=32u*1024u*1024u,"Running executable size exceeds budget");
    require(lower(running_image())==lower(path),"Running title differs");
    Poison guard{failed_};auto end=std::chrono::steady_clock::now()+std::chrono::seconds(20);
    send("getfile name=\""+path+"\"",end);require(status(end).first==203,"Running executable retrieval refused");
    auto length=exact(4,end);require(u32(length,0)==n,"Remote executable size differs");
    auto h=sha256(exact(n,end));guard.ok=true;
    require(lower(running_image())==lower(path),"Running title changed");return h;
}
}
