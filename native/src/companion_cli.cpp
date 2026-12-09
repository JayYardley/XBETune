#include "xbt/companion_session.hpp"
#include <charconv>
#include <iostream>
#include <algorithm>
namespace xbt {
namespace {
template<class T>T number(const std::string& s,int base){
    T n{};auto r=std::from_chars(s.data(),s.data()+s.size(),n,base);
    if(s.empty()||r.ec!=std::errc{}||r.ptr!=s.data()+s.size())throw Error("Invalid Companion numeric argument");
    return n;
}
Sha256 digest(const std::string& s){
    if(s.size()!=64)throw Error("Expected 64 hex run ID");
    Sha256 h{};for(std::size_t i=0;i<h.size();++i)h[i]=number<std::uint8_t>(s.substr(2*i,2),16);return h;
}
Bytes read_bounded(const std::filesystem::path& p,std::size_t limit){
    if(std::filesystem::is_symlink(p)||!std::filesystem::is_regular_file(p)||std::filesystem::file_size(p)>limit)
        throw Error("Missing or oversized local Companion input");
    auto b=load(p);if(b.empty()||b.size()>limit)throw Error("Invalid local Companion input");return b;
}
struct Key{
    Bytes bytes;
    explicit Key(const std::filesystem::path& p):bytes(read_bounded(p,32)){}
    ~Key(){volatile std::uint8_t* p=bytes.data();for(std::size_t i=0;i<bytes.size();++i)p[i]=0;}
};
}
std::optional<int> companion_cli(const std::vector<std::filesystem::path>& a){
    if(a.size()<2||(a[1]!="companion-receive"&&a[1]!="companion-verify-session"))return {};
    bool receive=a[1]=="companion-receive";
    if(a.size()!=(receive?12u:11u))throw Error("Usage: companion-receive original.xbe candidate.xbe config.ini hardware-profile relative-xbe session-hex run-id-hex key-file new-report-directory port; companion-verify-session uses same inputs without port");
    auto original=Xbe::open(a[2]),candidate=Xbe::open(a[3]);
    auto ini=read_bounded(a[4],256u*1024u),hardware=read_bounded(a[5],65536);
    auto scope=companion_scope(original,candidate,ini,hardware,a[6].generic_string(),number<std::uint64_t>(a[7].string(),16),digest(a[8].string()));
    Key key(a[9]);ScopedCompanionReport report;
    if(receive){
        if(std::filesystem::exists(a[10])||std::filesystem::is_symlink(a[10]))throw Error("Choose fresh Companion report directory");
        auto port=number<std::uint16_t>(a[11].string(),10);
        std::cerr<<"Companion loopback receiver: 127.0.0.1:"<<port<<'\n';
        report=receive_companion_loopback(port,scope,key.bytes);
        export_companion_report(a[10],report,key.bytes);
    }else report=verify_companion_report(a[10],scope,key.bytes);
    std::cout<<scoped_companion_json(report,key.bytes)<<'\n';
    return !report.packets.empty()&&(report.end==CompanionEnd::eof||report.end==CompanionEnd::limit)?0:3;
}
}
