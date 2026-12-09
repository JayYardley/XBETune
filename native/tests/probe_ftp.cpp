#include "xbt/probe_ftp.hpp"
#include "xbt/combined_probes.hpp"
#include <algorithm>
#include <iostream>
using namespace xbt;
namespace {
void check(bool b,const char* why){if(!b)throw Error(why);}
template<class F>void rejects(F f){try{f();}catch(const Error&){return;}throw Error("expected FTP refusal");}
struct Fake final:TcpChannel{
    Bytes bytes;std::size_t pos=0;std::vector<std::string>* commands;std::stop_source* cancel=nullptr;
    Fake(Bytes b,std::vector<std::string>* c,std::stop_source* s=nullptr):bytes(std::move(b)),commands(c),cancel(s){}
    std::size_t read(std::span<std::uint8_t> b,Deadline,std::stop_token)override{
        auto n=std::min({b.size(),bytes.size()-pos,std::size_t(7)});
        std::copy_n(bytes.begin()+static_cast<std::ptrdiff_t>(pos),n,b.begin());pos+=n;
        if(cancel)cancel->request_stop();return n;
    }
    void send(View b,Deadline,std::stop_token)override{
        check(commands!=nullptr,"unexpected data send");commands->emplace_back(b.begin(),b.end());
    }
};
Bytes bytes(std::string_view s){return Bytes(s.begin(),s.end());}
void suite(){
    ProbeFtpEndpoint e{"192.168.1.2","xbox","test",21,true,std::chrono::seconds(3)};
    auto run=sha256(Bytes{'r'});Bytes report(6100,42);
    const std::string prefix="220-Welcome\r\nhello\r\n220 ready\r\n331 pass\r\n230 ok\r\n200 binary\r\n250 cwd\r\n";
    const std::string pasv="227 Entering Passive Mode (8,8,8,8,20,5)\r\n";
    const std::string suffix="150 transfer\r\n226 complete\r\n";
    std::vector<std::string> commands;std::vector<std::uint16_t> ports;
    auto run_case=[&](std::string control,Bytes body,std::stop_source* cancel=nullptr){
        commands.clear();ports.clear();
        return ftp_probe_report(e,run,cancel?cancel->get_token():std::stop_token{},[&](std::string_view host,std::uint16_t port,Deadline,std::stop_token){
            check(host==e.host,"passive host pinned");ports.push_back(port);
            if(ports.size()==1)return std::make_unique<Fake>(bytes(control),&commands);
            check(ports.size()==2&&port==5125,"passive port");return std::make_unique<Fake>(body,nullptr,cancel);
        });
    };
    check(run_case(prefix+pasv+suffix,report)==report,"fragmented FTP transfer");
    check(commands==std::vector<std::string>{"USER xbox\r\n","PASS test\r\n","TYPE I\r\n","CWD /E\r\n","PASV\r\n","RETR "+probe_delivery_filename(run)+"\r\n"},"read-only command allowlist");
    rejects([&]{run_case(prefix+pasv+suffix,Bytes(6101));});
    rejects([&]{run_case(prefix+pasv+"150 transfer\r\n426 aborted\r\n",report);});
    rejects([&]{run_case(prefix+pasv+suffix,Bytes(91));});
    rejects([&]{run_case(prefix+"227 (8,8,8,8,0,21)\r\n"+suffix,report);});
    rejects([&]{run_case(prefix+"227 (8,8,8,8,256,1)\r\n"+suffix,report);});
    rejects([&]{run_case(prefix+pasv+"550 missing\r\n",report);});
    rejects([&]{run_case("220 "+std::string(1100,'a')+"\r\n",report);});
    std::stop_source cancel;rejects([&]{run_case(prefix+pasv+suffix,report,&cancel);});
    e.allow_plaintext=false;rejects([&]{run_case(prefix+pasv+suffix,report);});
    e.allow_plaintext=true;e.host="8.8.8.8";rejects([&]{run_case(prefix+pasv+suffix,report);});
    e.host="192.168.1.2";e.username="xbox\r\nDELE test";rejects([&]{run_case(prefix+pasv+suffix,report);});
}
}
int main(){try{suite();std::cout<<"native FTP report protocol passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
