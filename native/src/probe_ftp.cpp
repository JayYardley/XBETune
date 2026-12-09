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
        auto wipe=[&]{if(verb=="PASS"){volatile char* p=s.data();for(std::size_t i=0;i<s.size();++i)p[i]=0;}};
        try{io_.send(View(reinterpret_cast<const std::uint8_t*>(s.data()),s.size()),end_,stop_);}
        catch(...){wipe();throw;}
        wipe();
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
constexpr std::size_t xbe_cap=32u*1024u*1024u,ini_cap=256u*1024u;
void validate_endpoint(const ProbeFtpEndpoint& e){
    require(e.allow_plaintext&&local_ipv4(e.host)&&e.port&&credential(e.username,false)&&credential(e.password,true)&&
        e.timeout>=std::chrono::milliseconds(100)&&e.timeout<=std::chrono::seconds(60),"Explicit trusted-LAN FTP endpoint required");
}
bool path_component(std::string_view p){
    if(p.empty()||p.size()>42||p=="."||p==".."||p.front()==' '||p.back()==' '||p.back()=='.')return false;
    for(unsigned char c:p)if(c<32||c>126||std::string_view("<>:\"/\\|?*+,;=[]").find(static_cast<char>(c))!=std::string_view::npos)return false;
    return true;
}
void relative_path(std::string_view p){
    require(!p.empty()&&p.size()<=512,"Invalid FTP relative path");
    for(;;){
        auto slash=p.find('/');require(path_component(p.substr(0,slash)),"Unsafe FTP path component");
        if(slash==std::string_view::npos)break;
        p.remove_prefix(slash+1);
    }
}
std::string game_path(std::string_view p){
    require(p.size()>3&&p.size()<=512&&p[0]=='/'&&(p[1]=='E'||p[1]=='F'||p[1]=='G')&&p[2]=='/',"Expected explicit Xbox HDD game folder");
    relative_path(p.substr(3));return std::string(p);
}
class Transfer{
    const ProbeFtpEndpoint& e_;const FtpConnect& connect_;std::stop_token stop_;
    Deadline end_;std::unique_ptr<TcpChannel> channel_;Control c_;
    std::unique_ptr<TcpChannel> dial(std::uint16_t port){
        live(end_,stop_);
        auto channel=connect_?connect_(e_.host,port,end_,stop_):connect_local_tcp(e_.host,port,end_,stop_);
        require(bool(channel),"FTP connection unavailable");return channel;
    }
    std::unique_ptr<TcpChannel> passive(){return dial(passive_port(c_.command("PASV")));}
    void finish(){auto final=c_.reply();require(final.code==226||final.code==250,"FTP transfer incomplete");live(end_,stop_);}
public:
    Transfer(const ProbeFtpEndpoint& e,const FtpConnect& connector,std::stop_token stop):
        e_(e),connect_(connector),stop_(stop),end_(std::chrono::steady_clock::now()+e.timeout),
        channel_(dial(e.port)),c_(*channel_,end_,stop_){
        require(c_.reply().code==220,"FTP greeting refused");
        auto login=c_.command("USER",e.username);
        if(login.code==331)require(c_.command("PASS",e.password).code==230,"FTP authentication failed");
        else require(login.code==230,"FTP authentication failed");
        require(c_.command("TYPE","I").code==200,"FTP binary mode refused");
    }
    void cwd(std::string_view p){require(c_.command("CWD",p).code==250,"FTP directory unavailable");}
    void library(){
        auto r=c_.command("CWD","XBETune Library");
        if(r.code==250)return;
        require(r.code==550&&c_.command("MKD","XBETune Library").code==257,"FTP library unavailable");
        cwd("XBETune Library");
    }
    void mkdir(std::string_view p){require(c_.command("MKD",p).code==257,"FTP fresh stage directory refused");}
    Bytes download(std::string_view path,std::size_t cap){
        auto data=passive();
        auto preliminary=c_.command("RETR",path);
        require(preliminary.code==125||preliminary.code==150,"FTP file unavailable");
        Bytes raw;raw.reserve(std::min<std::size_t>(cap,65536));std::array<std::uint8_t,16384> buf{};
        for(;;){
            live(end_,stop_);auto n=data->read(buf,end_,stop_);
            require(n<=buf.size()&&n<=cap-raw.size(),"FTP file exceeds size cap");
            if(!n)break;
            raw.insert(raw.end(),buf.begin(),buf.begin()+static_cast<std::ptrdiff_t>(n));
        }
        data.reset();finish();return raw;
    }
    void upload(std::string_view name,View bytes){
        auto data=passive();
        auto r=c_.command("STOR",name);
        require(r.code==125||r.code==150,"FTP staging upload refused");
        while(!bytes.empty()){
            live(end_,stop_);auto n=std::min<std::size_t>(bytes.size(),16384);
            data->send(bytes.first(n),end_,stop_);bytes=bytes.subspan(n);
        }
        data.reset();finish();
    }
};
bool same(View a,View b){return a.size()==b.size()&&std::equal(a.begin(),a.end(),b.begin());}
}
Bytes ftp_probe_report(const ProbeFtpEndpoint& e,const Sha256& run,std::stop_token stop,const FtpConnect& connect){
    validate_endpoint(e);auto name=probe_delivery_filename(run);
    Transfer t(e,connect,stop);t.cwd("/E");
    auto raw=t.download(name,6100);require(raw.size()>=92,"FTP report truncated");return raw;
}
ProbeFtpStage ftp_stage_probe(const ProbeFtpEndpoint& endpoint,std::string_view root,
        std::string_view relative_xbe,std::string_view ini_name,const Sha256& run,
        View original,View candidate,View ini,const ProbeBackupSink& backup,
        std::stop_token stop,const FtpConnect& connector){
    validate_endpoint(endpoint);
    auto game=game_path(root);relative_path(relative_xbe);
    require(relative_xbe.ends_with(".xbe")&&path_component(ini_name)&&ini_name.ends_with(".ini"),"Invalid scoped deployment filenames");
    require(!original.empty()&&original.size()<=xbe_cap&&!candidate.empty()&&candidate.size()<=xbe_cap&&
        !ini.empty()&&ini.size()<=ini_cap&&bool(backup),"Invalid staged artifacts");
    auto folder=probe_delivery_filename(run).substr(0,36);
    Transfer t(endpoint,connector,stop);
    t.cwd(game);
    auto previous=t.download(relative_xbe,xbe_cap);
    require(same(previous,original)||same(previous,candidate),"Remote executable differs from original and candidate");
    auto previous_hash=sha256(previous);bool already=same(previous,candidate);
    // No remote writes before the caller has durably retained the bytes.
    backup(previous);
    t.library();t.mkdir(folder);t.cwd(folder);
    t.upload("candidate.xbe",candidate);
    require(same(t.download("candidate.xbe",candidate.size()),candidate),"Staged XBE readback differs");
    t.upload(ini_name,ini);
    require(same(t.download(ini_name,ini.size()),ini),"Staged INI readback differs");
    t.cwd(game);
    require(same(t.download(relative_xbe,xbe_cap),previous),"Live executable changed during staging");
    return {game+"/XBETune Library/"+folder,previous_hash,sha256(candidate),sha256(ini),already};
}
}
