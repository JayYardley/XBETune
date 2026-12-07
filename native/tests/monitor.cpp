#include "xbt/monitor.hpp"
#include <iostream>
#include <algorithm>
using namespace xbt;
namespace {
void require(bool b,const char* why){if(!b)throw Error(why);}
template<class F>void rejects(F f){try{f();}catch(const Error&){return;}throw Error("Expected refusal");}
struct Script:MonitorTransport{
    Bytes reply;std::size_t pos{};std::string commands;
    explicit Script(std::string s):reply(s.begin(),s.end()){}
    std::size_t read(std::span<std::uint8_t> b,Deadline,std::stop_token)override{
        auto n=std::min({b.size(),reply.size()-pos,std::size_t(3)});
        std::copy_n(reply.begin()+static_cast<std::ptrdiff_t>(pos),n,b.begin());pos+=n;return n;
    }
    void send(View b,Deadline,std::stop_token)override{commands.append(b.begin(),b.end());}
};
const std::string greeting="201- connected\r\n";
const std::string running="202- multi\r\nname=\"E:\\Games\\Test\\default.xbe\"\r\n.\r\n";
void protocol(){
    require(local_ipv4("192.168.1.3")&&local_ipv4("10.0.0.1")&&local_ipv4("172.31.1.1")&&local_ipv4("127.0.0.1"),"local IP");
    for(auto s:{"8.8.8.8","0.0.0.0","172.32.0.1","192.168.01.1","localhost","192.168.1.1\n","1.2.3.4.5"})require(!local_ipv4(s),"reject IP");
    require(console_path("\\Device\\CdRom0\\default.xbe")=="\\Device\\CdRom0\\default.xbe","device path");
    for(auto s:{"E:\\..\\default.xbe","E:\\a\"\\default.xbe","E:\\a\\file.ini","default.xbe","E:\\\\default.xbe"})rejects([&]{console_path(s);});
    auto io=std::make_unique<Script>(greeting+running+"202- maps\r\nbase=0x10000 size=0x2000 protect=0x04\r\n.\r\n202- data\r\n0102 0304\r\n.\r\n");
    auto ptr=io.get();Monitor m(std::move(io));require(m.running_image()=="E:\\Games\\Test\\default.xbe","path");
    auto regions=m.regions();require(m.memory(0x10000,4,regions)==Bytes({1,2,3,4}),"fragmented memory");
    require(ptr->commands=="xbeinfo running\r\nwalkmem\r\ngetmem addr=0x10000 length=0x4\r\n","exact commands");
    rejects([&]{m.memory(0x11fff,2,regions);});rejects([&]{m.memory(0x10000,65,regions);});
    regions[0].protect=0x104;rejects([&]{m.memory(0x10000,1,regions);});
    std::string bin="203- binary\r\n";bin.append("\x03\0\0\0",4);bin+="abc";
    auto hashio=std::make_unique<Script>(greeting+running+bin+running);
    Monitor h(std::move(hashio));require(h.running_hash("E:\\Games\\Test\\default.xbe",3)==sha256(Bytes{'a','b','c'}),"binary identity");
    auto failio=std::make_unique<Script>(greeting+running+bin);
    Monitor fail(std::move(failio));rejects([&]{fail.running_hash("E:\\Games\\Test\\default.xbe",4);});rejects([&]{fail.running_image();});
    auto malformed=std::make_unique<Script>(greeting+"202- multi\r\nname=\"E:\\a.xbe\" launchpath=\"E:\\b.xbe\"\r\n.\r\n");
    Monitor wrong(std::move(malformed));rejects([&]{wrong.running_image();});
    std::vector<Region> readable{{0x10000,0x1000,4}};
    for(auto bad:{"202- data\r\nff\r\n.\r\n","202- data\r\nabcdef\r\n.\r\n","202- data\r\nzzzz\r\n.\r\n","403- denied\r\n"}){
        Monitor invalid(std::make_unique<Script>(greeting+bad));rejects([&]{invalid.memory(0x10000,2,readable);});
        rejects([&]{invalid.running_image();});
    }
    std::stop_source stop;stop.request_stop();rejects([&]{Monitor stopped(std::make_unique<Script>(greeting),std::chrono::seconds(3),stop.get_token());});
}
}
int main(){try{protocol();std::cout<<"native read-only monitor protocol passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
