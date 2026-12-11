#include "../runtime/probe_mailbox.h"
#include "xbt/arena_highwater.hpp"
#include "xbt/lifetime_ledger.hpp"
#include "xbt/device_recorder.hpp"
#include <atomic>
#include <chrono>
#include <thread>
#include <iostream>
using namespace xbt;
namespace {
void check(bool b,const char* why){if(!b)throw Error(why);}
template<class T>View bytes(const T& a){return {reinterpret_cast<const std::uint8_t*>(a.data()),sizeof(a)};}
void suite(){
    constexpr unsigned MiB=1024*1024;
    std::array<unsigned,8> arena{},snap{};
    std::array<unsigned,XBT_MAILBOX_ARENA_WORDS> mb{};
    auto gen=xbt_probe_request(mb.data(),static_cast<unsigned>(mb.size()));check(gen==1,"first generation");
    check(!xbt_probe_request(mb.data(),static_cast<unsigned>(mb.size())),"one pending");
    check(!xbt_probe_read(mb.data(),static_cast<unsigned>(mb.size()),gen,snap.data(),8),"not yet published");
    mb[0]=1;
    xbt_arena_highwater_publish(arena.data(),0x200000,0x200000+MiB,0x200000+32*MiB,32*MiB,mb.data(),static_cast<unsigned>(mb.size()));
    check(arena[1]==0&&arena[2]==1&&mb[2]==0,"reader contention does not fault producer");
    mb[0]=0;
    xbt_arena_highwater_publish(arena.data(),0x200000,0x200000+2*MiB,0x200000+32*MiB,32*MiB,mb.data(),static_cast<unsigned>(mb.size()));
    check(xbt_probe_read(mb.data(),static_cast<unsigned>(mb.size()),gen,snap.data(),8),"published");
    auto a=decode_arena_peak(bytes(snap),bytes(snap),32*MiB);check(a.usable&&a.updates==2&&a.peak_bytes==2*MiB,"normalized lock");
    xbt_arena_highwater_publish(arena.data(),0x200000,0x200000+3*MiB,0x200000+32*MiB,32*MiB,mb.data(),static_cast<unsigned>(mb.size()));
    check(xbt_probe_read(mb.data(),static_cast<unsigned>(mb.size()),gen,snap.data(),8)&&snap[2]==2,"immutable publication");
    auto next=xbt_probe_request(mb.data(),static_cast<unsigned>(mb.size()));check(next==2&&!xbt_probe_read(mb.data(),static_cast<unsigned>(mb.size()),gen,snap.data(),8),"old generation refused");
    xbt_arena_highwater_publish(arena.data(),0x200000,0x200000-1,0x200000+32*MiB,32*MiB,mb.data(),static_cast<unsigned>(mb.size()));
    check(xbt_probe_read(mb.data(),static_cast<unsigned>(mb.size()),next,snap.data(),8)&&!decode_arena_peak(bytes(snap),bytes(snap),32*MiB).usable&&snap[1]==4,"fault retained");
    mb[1]=mb[2]=0xffffffffu;check(!xbt_probe_request(mb.data(),static_cast<unsigned>(mb.size())),"no wrap");
    std::array<unsigned,20> device{},ds{};
    std::array<unsigned,XBT_MAILBOX_DEVICE_WORDS> dm{};
    std::array<unsigned,13> pp{1280,720,6,2,0x11,1,0,0,1,0x2a,0x40,60,1};
    gen=xbt_probe_request(dm.data(),static_cast<unsigned>(dm.size()));
    xbt_device_record_publish(device.data(),0,pp.data(),0,dm.data(),static_cast<unsigned>(dm.size()));
    check(xbt_probe_read(dm.data(),static_cast<unsigned>(dm.size()),gen,ds.data(),20)&&decode_device_record(bytes(ds),bytes(ds)).pending,"device entered");
    next=xbt_probe_request(dm.data(),static_cast<unsigned>(dm.size()));
    xbt_device_record_publish(device.data(),1,nullptr,0x8007000e,dm.data(),static_cast<unsigned>(dm.size()));
    check(xbt_probe_read(dm.data(),static_cast<unsigned>(dm.size()),next,ds.data(),20)&&decode_device_record(bytes(ds),bytes(ds)).result==0x8007000e,"device result");
    std::array<unsigned,1024> ledger{},ls{};
    std::array<unsigned,XBT_MAILBOX_LEDGER_WORDS> lm{};
    gen=xbt_probe_request(lm.data(),static_cast<unsigned>(lm.size()));
    xbt_lifetime_ledger_publish(ledger.data(),14,0x12345678,MiB,lm.data(),static_cast<unsigned>(lm.size()));
    check(xbt_probe_read(lm.data(),static_cast<unsigned>(lm.size()),gen,ls.data(),1024)&&decode_lifetime_ledger(bytes(ls),bytes(ls)).pool.live_requested==MiB,"ledger publish");
    check(!xbt_probe_read(lm.data(),static_cast<unsigned>(lm.size()),gen,ls.data(),1023),"wrong extent");
    // One producer and one reader: never hold recorder gate in reader.
    // Continue updating until reader has collected 200 generations or
    // a bounded deadline signals failure, then join before inspection.
    std::array<unsigned,8> concurrent{},cs{};
    std::array<unsigned,XBT_MAILBOX_ARENA_WORDS> shared{};
    std::atomic<bool> done=false;
    std::thread producer([&]{
        while(!done.load(std::memory_order_acquire)){
            xbt_arena_highwater_publish(concurrent.data(),0x200000,0x200000+MiB,0x200000+32*MiB,32*MiB,shared.data(),static_cast<unsigned>(shared.size()));
            std::this_thread::yield();
        }
    });
    bool ok=true;unsigned collected=0,last=0;
    auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(5);
    unsigned request=0;
    while(collected<200&&std::chrono::steady_clock::now()<deadline){
        if(!request)request=xbt_probe_request(shared.data(),static_cast<unsigned>(shared.size()));
        if(request&&xbt_probe_read(shared.data(),static_cast<unsigned>(shared.size()),request,cs.data(),8)){
            auto p=decode_arena_peak(bytes(cs),bytes(cs),32*MiB);
            if(!p.usable||p.updates<=last){ok=false;break;}
            last=p.updates;++collected;request=0;
        }
        std::this_thread::yield();
    }
    done.store(true,std::memory_order_release);producer.join();
    check(ok&&collected==200&&!concurrent[1],"concurrent publication");
}
}
int main(){try{suite();std::cout<<"native probe mailbox passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
