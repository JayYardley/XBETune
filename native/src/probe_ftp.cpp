#include "xbt/probe_ftp.hpp"
#include "xbt/combined_probes.hpp"
#include <algorithm>
#include <charconv>
namespace xbt {
namespace {
void require(bool b,const char* why){if(!b)throw Error(why);}
void live(Deadline end,std::stop_token stop){require(!stop.stop_requested()&&std::chrono::steady_clock::now()<end,"FTP cancelled or timed out");}
bool credential(std::string_view v,bool empty_ok){
    return (empty_ok||!v.empty())&&v.size()<=128&&std::all_of(v.begin(),v.end(),[](unsigned char c){return c>=32&&c<=126;});
}
unsigned number(std::string_view s,unsigned cap){
    unsigned v=0;auto [p,e]=std::from_chars(s.data(),s.data()+s.size(),v);
    require(!s.empty()&&s.size()<=3&&e==std::errc{}&&p==s.data()+s.size()&&v<=cap,"Malformed FTP number");return v;
}
struct Reply{unsigned code{};std::string line;};
class Control{
    TcpChannel& io_;Deadline end_;std::stop_token stop_;
    std::array<std::uint8_t,512> buf_{};std::size_t at_=0,size_=0,total_=0;
    std::string line(){
        std::string s;
        while(s.size()<1024){
            live(end_,stop_);
            if(at_==size_){size_=io_.read(buf_,end_,stop_);at_=0;require(size_&&size_<=buf_.size(),"FTP control EOF or invalid read");}
            auto ch=buf_[at_++];require(++total_<=32768,"FTP control response exceeds budget");
            if(ch=='\n'){require(!s.empty()&&s.back()=='\r',"Malformed FTP line ending");s.pop_back();return s;}
            require(ch=='\r'||(ch>=32&&ch<=126),"Invalid FTP control byte");
            require(s.empty()||s.back()!='\r',"Malformed FTP CR");s+=static_cast<char>(ch);
        }
        throw Error("FTP control line too long");
    }
public:
    Control(TcpChannel& io,Deadline end,std::stop_token stop):io_(io),end_(end),stop_(stop){}
    Reply reply(){
        auto s=line();require(s.size()>=4&&(s[3]==' '||s[3]=='-'),"Malformed FTP reply");
        auto code=number(std::string_view(s).substr(0,3),599);require(code>=100,"Invalid FTP status");
        if(s[3]=='-'){
            auto prefix=s.substr(0,3)+" ";
            for(unsigned i=0;i<31;++i){s=line();if(s.starts_with(prefix))return {code,std::move(s)};}
            throw Error("FTP multiline reply exceeds budget");
        }
        return {code,std::move(s)};
    }
    Reply command(std::string_view verb,std::string_view arg={}){
        live(end_,stop_);std::string s(verb);
        if(!arg.empty()||verb=="PASS"){s+=' ';s+=arg;}s+="\r\n";
        io_.send(View(reinterpret_cast<const std::uint8_t*>(s.data()),s.size()),end_,stop_);
        // Don't retain/log credential-bearing commands or server messages.
        if(verb=="PASS"){volatile char* p=s.data();for(std::size_t i=0;i<s.size();++i)p[i]=0;}
        return reply();
    }
};
std::uint16_t passive_port(const Reply& r){
    require(r.code==227,"FTP passive mode refused");
    auto a=r.line.find('('),b=r.line.find(')',a==std::string::npos?0:a+1);
    require(a!=std::string::npos&&b!=std::string::npos&&b>a+1,"Malformed FTP passive reply");
    auto data=std::string_view(r.line).substr(a+1,b-a-1);std::array<unsigned,6> v{};
    for(std::size_t i=0;i<v.size();++i){
        auto comma=data.find(',');require((i<5)==(comma!=std::string_view::npos),"Malformed FTP passive tuple");
        v[i]=number(data.substr(0,comma),255);if(i<5)data.remove_prefix(comma+1);
    }
    auto port=v[4]*256+v[5];require(port>=1024,"Unsafe FTP data port");return static_cast<std::uint16_t>(port);
}
}
Bytes ftp_probe_report(const ProbeFtpEndpoint& e,const Sha256& run,std::stop_token stop,const FtpConnect& connect){
    require(e.allow_plaintext&&local_ipv4(e.host)&&e.port&&credential(e.username,false)&&credential(e.password,true)&&
        e.timeout>=std::chrono::milliseconds(100)&&e.timeout<=std::chrono::seconds(60),"Explicit trusted-LAN FTP endpoint required");
    auto filename=probe_delivery_filename(run);
    auto end=std::chrono::steady_clock::now()+e.timeout;
    auto dial=[&](std::uint16_t port){
        live(end,stop);
        auto channel=connect?connect(e.host,port,end,stop):connect_local_tcp(e.host,port,end,stop);
        require(bool(channel),"FTP connection unavailable");return channel;
    };
    auto channel=dial(e.port);Control c(*channel,end,stop);
    require(c.reply().code==220,"FTP greeting refused");
    auto login=c.command("USER",e.username);
    if(login.code==331)require(c.command("PASS",e.password).code==230,"FTP authentication failed");
    else require(login.code==230,"FTP authentication failed");
    require(c.command("TYPE","I").code==200,"FTP binary mode refused");
    require(c.command("CWD","/E").code==250,"FTP E partition unavailable");
    auto port=passive_port(c.command("PASV"));
    // Ignore server-supplied IPv4 address, pin data connection to control
    // endpoint. No active FTP or arbitrary destinations.
    auto data=dial(port);
    auto preliminary=c.command("RETR",filename);
    require(preliminary.code==125||preliminary.code==150,"FTP report not available");
    Bytes raw;raw.reserve(6100);std::array<std::uint8_t,512> buf{};
    for(;;){
        live(end,stop);auto n=data->read(buf,end,stop);
        require(n<=buf.size()&&n<=6100-raw.size(),"FTP report exceeds size cap");
        if(!n)break;
        raw.insert(raw.end(),buf.begin(),buf.begin()+static_cast<std::ptrdiff_t>(n));
    }
    data.reset();auto final=c.reply();require(final.code==226||final.code==250,"FTP transfer incomplete");
    require(raw.size()>=92,"FTP report truncated");
    live(end,stop);return raw;
}
}
