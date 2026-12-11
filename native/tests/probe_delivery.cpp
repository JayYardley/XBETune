#include "../runtime/probe_delivery.h"
#include "../runtime/probe_mailbox.h"
#include "xbt/combined_probes.hpp"
#include "fixture.hpp"
#include <algorithm>
#include <iostream>
using namespace xbt;
namespace {
void check(bool b,const char* why){if(!b)throw Error(why);}
struct Fake{unsigned irql{},creates{},writes{},flushes{},closes{},failure{};std::string path;Bytes file;};
Fake f;
unsigned char XBT_FILECALL irql(){return static_cast<unsigned char>(f.irql);}
unsigned XBT_FILECALL create(void** h,unsigned access,xbt_file_object* o,xbt_file_io* io,xbt_file_offset*,unsigned attr,unsigned share,unsigned disp,unsigned options){
    ++f.creates;f.path.assign(o->name->buffer,o->name->length);
    check(!o->root&&o->attributes==0x40&&access==0x00100002u&&attr==0x80&&!share&&disp==2&&options==0x60,"create new only");
    if(f.failure==1)return 0xc0000035u;*h=&f;io->status=0;io->info=2;return 0;
}
unsigned XBT_FILECALL write_file(void* h,void*,void*,void*,xbt_file_io* io,const void* p,unsigned n,xbt_file_offset* at){
    check(h==&f&&!at->lo&&!at->hi,"write offset");++f.writes;
    auto b=static_cast<const std::uint8_t*>(p);f.file.assign(b,b+n);
    io->status=0;io->info=f.failure==2?n-1:n;return 0;
}
unsigned XBT_FILECALL flush(void* h,xbt_file_io* io){check(h==&f,"flush handle");++f.flushes;io->status=0;return f.failure==3?0xc0000001u:0;}
unsigned XBT_FILECALL close_file(void* h){check(h==&f,"close handle");++f.closes;return f.failure==4?0xc0000001u:0;}
void suite(){
    Xbe x(xbt::test::fixture());std::array<ProbeSpec,1> specs{{{ProbeKind::arena,0x11006,32u*1024*1024}}};
    auto contract=make_probe_contract(x,x,Bytes{'i'},Bytes{'h'},"default.xbe",sha256(Bytes{'e'}),sha256(Bytes{'r'}),specs);
    for(unsigned failure=0;failure<=4;++failure){
        f={};f.failure=failure;
        xbt_driver_state s{};xbt_driver_config c{};xbt_delivery_state d{};
        std::array<unsigned,13> mb{};std::array<unsigned,8> arena{};std::array<unsigned,XBT_CONTROLLER_MAX_WORDS> out{};
        c.stride=1;c.ticks=4;c.count=1;c.probes[0]={3,0x11006,32u*1024*1024,13,mb.data()};
        std::copy(contract.experiment.begin(),contract.experiment.end(),c.experiment);
        std::copy(contract.run_id.begin(),contract.run_id.end(),c.run);
        auto tick=[&]{xbt_probe_drive_file(&s,&c,out.data(),&d,create,write_file,flush,close_file,irql);};
        tick();check(!f.creates&&!s.status,"disabled");
        c.enabled=1;tick();
        xbt_arena_highwater_publish(arena.data(),0x200000,0x300000,0x2200000,32u*1024*1024,mb.data(),13);
        f.irql=2;tick();check(s.status==2&&!f.creates&&!d.status,"defer nonpassive");
        f.irql=0;tick();check(d.status==(failure?3u:2u)&&f.creates==1,"terminal delivery");
        check(f.path=="\\Device\\Harddisk0\\Partition1\\"+probe_delivery_filename(contract.run_id),"run-specific filename");
        check(f.closes==(failure==1?0u:1u),"handle close");
        if(!failure){auto r=decode_probe_report(f.file,contract);check(r.mailbox_report&&r.sequence==1&&d.bytes==f.file.size(),"import persisted report");}
        if(failure==2)check(!f.flushes&&d.stage==2,"short write");
        if(failure==3)check(d.stage==3,"flush failure");
        if(failure==4)check(d.stage==4,"close failure");
        tick();check(f.creates==1,"no retry");
    }
}
}
int main(){try{suite();std::cout<<"native probe file delivery passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
