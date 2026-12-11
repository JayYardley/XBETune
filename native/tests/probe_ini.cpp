#include "../runtime/probe_ini.h"
#include "../runtime/probe_mailbox.h"
#include "xbt/combined_probes.hpp"
#include "fixture.hpp"
#include <algorithm>
#include <iostream>
using namespace xbt;
namespace {
void check(bool b,const char* why){if(!b)throw Error(why);}
std::string content,path;unsigned opens,reads,closes,level,fail;std::size_t read_chunk=127;
unsigned char XBT_FILECALL irql(){return static_cast<unsigned char>(level);}
unsigned XBT_FILECALL open_file(void** h,unsigned access,xbt_file_object* o,xbt_file_io* io,unsigned share,unsigned opts){
    ++opens;path.assign(o->name->buffer,o->name->length);check(access==0x00100001&&share==1&&opts==0x60,"read only open");
    if(fail==1)return 0xc0000034u;
    *h=&opens;io->status=0;return 0;
}
unsigned XBT_FILECALL read_file(void*,void*,void*,void*,xbt_file_io* io,void* dst,unsigned n,xbt_file_offset* pos){
    ++reads;if(fail==2)return 0xc0000001u;
    auto off=static_cast<std::size_t>(pos->lo);auto count=std::min({static_cast<std::size_t>(n),content.size()-off,read_chunk});
    std::copy_n(content.data()+off,count,static_cast<char*>(dst));io->status=0;io->info=static_cast<unsigned>(count);return 0;
}
unsigned XBT_FILECALL close_file(void*){++closes;return fail==3?1u:0u;}
extern "C" int xbt_ini_u32(const char*,unsigned,const char*,const char*,unsigned,unsigned,unsigned*);
std::string padded(std::string base,std::size_t size){
    while(base.size()<size){
        auto n=std::min<std::size_t>(size-base.size(),1000);
        base.append(n-1,';');base+='\n';
    }
    return base;
}
unsigned crc32(std::string_view s){
    unsigned c=0xffffffffu;for(unsigned char ch:s){c^=ch;for(unsigned j=0;j<8;++j)c=(c>>1)^((0u-(c&1u))&0xedb88320u);}return ~c;
}
void suite(){
    Xbe x(xbt::test::fixture());MemoryScope scope{x.hash(),sha256(Bytes{'h'}),sha256(Bytes{'c'}),"nested/default.xbe"};
    auto blob=probe_logging_descriptor(scope,"xbetune.ini");auto section=probe_logging_section(scope);
    auto prefix="["+section+"]\r\n";
    const std::string loaded="\\Device\\Harddisk0\\Partition1\\Games\\Example\\nested\\default.xbe";
    xbt_file_string image{static_cast<unsigned short>(loaded.size()),static_cast<unsigned short>(loaded.size()+1),loaded.c_str()};
    const auto good=prefix+"diagnostic_logging=1\n";
    const std::vector<std::pair<std::string,unsigned>> cases{
        {prefix+"diagnostic_logging=1\r\n",2},{prefix+"diagnostic_logging=0\n",3},{prefix,4},
        {prefix+"diagnostic_logging=1\ndiagnostic_logging=0\n",4},
        {"[wrong]\ndiagnostic_logging=1\n",4},{prefix+"diagnostic_logging=2\n",4},
        {prefix+"diagnostic_logging=1\n"+std::string(4100,';'),4},
        {padded(good,50000),2},{padded(good,256*1024),2},{padded(good,256*1024+1),4},
        {padded(good,50000)+"diagnostic_logging=0\n",4},
        {padded(good,50000)+prefix+"diagnostic_logging=1\n",4},
        {good+";"+std::string(4095,'a')+"\n",2},{good+";"+std::string(4096,'a')+"\n",4},
        {prefix+"diagnostic_logging=1",2},{prefix+"diagnostic_logging=1\r",4},
        {good+std::string("a\0b",3),4},{good+";\rnot newline\n",4}};
    for(auto& [text,expected]:cases){
        content=text;opens=reads=closes=fail=0;level=2;read_chunk=127;
        unsigned value=99;
        auto ok=xbt_ini_u32(content.data(),static_cast<unsigned>(content.size()),section.c_str(),"diagnostic_logging",0,1,&value);
        check((ok?(value?2u:3u):4u)==expected,"buffered parser equivalence");
        xbt_driver_state s{};xbt_driver_config c{};xbt_ini_delivery_state d{};
        std::array<unsigned,XBT_CONTROLLER_MAX_WORDS> out{};
        std::array<unsigned,13> mb{};
        c.enabled=1;c.stride=1;c.ticks=4;c.count=1;c.probes[0]={3,0x11006,32u*1024*1024,13,mb.data()};
        c.experiment[0]=1;c.run[0]=2;
        auto tick=[&]{xbt_probe_drive_ini(&s,&c,out.data(),&d,nullptr,nullptr,nullptr,close_file,irql,&image,open_file,read_file,blob.data(),static_cast<unsigned>(blob.size()));};
        tick();check(!d.gate&&!opens,"defer nonpassive");level=0;tick();
        check(d.gate==expected&&opens==1&&closes==1,"strict INI gate");
        check(path=="\\Device\\Harddisk0\\Partition1\\Games\\Example\\xbetune.ini","nested resolution");
        check((s.status!=0)==(expected==2),"only explicit opt in");
        if(expected!=4)check(d.bytes==content.size()&&d.crc==crc32(content),"full configuration CRC");
        tick();check(opens==1,"one read per launch");
    }
    content=prefix+"diagnostic_logging=1\r\n";level=0;read_chunk=1;
    opens=reads=closes=fail=0;
    {
        xbt_driver_state s{};xbt_driver_config c{};c.enabled=1;xbt_ini_delivery_state d{};std::array<unsigned,XBT_CONTROLLER_MAX_WORDS> out{};
        xbt_probe_drive_ini(&s,&c,out.data(),&d,nullptr,nullptr,nullptr,close_file,irql,&image,open_file,read_file,blob.data(),static_cast<unsigned>(blob.size()));
        check(d.gate==2&&d.bytes==content.size()&&d.crc==crc32(content),"every byte boundary including CR LF");
    }
    content=padded(good,5000);opens=reads=closes=fail=0;
    {
        xbt_driver_state s{};xbt_driver_config c{};c.enabled=1;xbt_ini_delivery_state d{};std::array<unsigned,XBT_CONTROLLER_MAX_WORDS> out{};
        xbt_probe_drive_ini(&s,&c,out.data(),&d,nullptr,nullptr,nullptr,close_file,irql,&image,open_file,read_file,blob.data(),static_cast<unsigned>(blob.size()));
        check(d.gate==4&&reads==4096&&!s.status&&closes==1,"bounded fragmented read");
    }
    read_chunk=127;content=good;
    auto id=sha256(Bytes{'r'});auto other=sha256(Bytes{'s'});
    const std::vector<std::pair<std::string,unsigned>> runs{
        {good,4},{prefix+"diagnostic_logging=0\n",3},{good+"diagnostic_run_id="+hex(id)+"\n",2},
        {good+"diagnostic_run_id="+hex(other)+"\n",2},{good+"diagnostic_run_id="+std::string(64,'0')+"\n",4},
        {good+"diagnostic_run_id="+std::string(63,'a')+"\n",4},
        {good+"diagnostic_run_id="+std::string(64,'z')+"\n",4},
        {good+"diagnostic_run_id="+hex(id)+"\ndiagnostic_run_id="+hex(other)+"\n",4}};
    for(std::size_t i=0;i<runs.size();++i){
        content=runs[i].first;opens=reads=closes=fail=0;
        xbt_driver_state s{};xbt_driver_config c{};xbt_reusable_delivery_state r{};
        std::array<unsigned,13> mb{};std::array<unsigned,XBT_CONTROLLER_MAX_WORDS> out{};
        c.enabled=1;c.stride=1;c.ticks=3;c.count=1;c.experiment[0]=1;
        c.probes[0]={3,0x11006,32u*1024*1024,13,mb.data()};
        auto tick=[&]{xbt_probe_drive_run(&s,&c,out.data(),&r,nullptr,nullptr,nullptr,close_file,irql,&image,open_file,read_file,blob.data(),static_cast<unsigned>(blob.size()));};
        tick();check(r.ini.gate==runs[i].second&&opens==1,"reusable run gate");
        if(r.ini.gate==2){
            auto expected=i==2?id:other;
            check(std::equal(expected.begin(),expected.end(),r.effective.run)&&mb[1]==1,"effective run identity");
            tick();tick();
            check(s.status==2&&std::equal(expected.begin(),expected.end(),reinterpret_cast<unsigned char*>(out.data())+56),"wire run identity");
        }else check(!s.status&&!mb[1],"invalid run disabled");
        check(std::all_of(std::begin(c.run),std::end(c.run),[](auto v){return v==0;}),"template immutable");
    }
    content=good;
    for(unsigned problem=1;problem<=3;++problem){
        fail=problem;opens=reads=closes=0;xbt_driver_state s{};xbt_driver_config c{};c.enabled=1;
        xbt_ini_delivery_state d{};std::array<unsigned,XBT_CONTROLLER_MAX_WORDS> out{};
        xbt_probe_drive_ini(&s,&c,out.data(),&d,nullptr,nullptr,nullptr,close_file,irql,&image,open_file,read_file,blob.data(),static_cast<unsigned>(blob.size()));
        check(d.gate==4&&!s.status&&opens==1&&closes==(problem==1?0u:1u),"file failure off");
    }
}
}
int main(){try{suite();std::cout<<"native probe INI gate passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
