#include "xbt/lifetime.hpp"
#include "fixture.hpp"
#include <iostream>
using namespace xbt;
namespace {
void check(bool b,const char* s){if(!b)throw Error(s);}
Sha256 id(unsigned char c){Sha256 h{};h[0]=c;return h;}
Bytes image(){
    auto b=xbt::test::fixture();
    const Bytes code{0x90,0xff,0x15,0,0x20,1,0,0xff,0x15,4,0x20,1,0,
        0xff,0x15,8,0x20,1,0,0xff,0x15,12,0x20,1,0,0xc3};
    std::copy(code.begin(),code.end(),b.begin()+0x1000);
    xbt::test::put(b,0x2000,0x8000000e);xbt::test::put(b,0x2004,0x80000011);
    xbt::test::put(b,0x2008,0x800000a5);xbt::test::put(b,0x200c,0x800000ab);return b;
}
void suite(){
    Xbe x(image());MemoryScope scope{x.hash(),id(2),id(3),"game/default.xbe"};
    LifetimeTrace t;t.scope=scope;t.candidate=x.hash();t.run_id=id(4);t.empty_at_start=t.closed_capture=true;
    t.observed_sites={0x11001,0x11007,0x1100d,0x11013};
    const std::vector phases{MemoryPhase::menu,MemoryPhase::gameplay,MemoryPhase::transition,MemoryPhase::movie};
    auto add=[&](MemoryPhase p,std::uint32_t va,std::uint32_t ptr,std::uint32_t n,bool marker=false){
        t.events.push_back({static_cast<std::uint32_t>(t.events.size()+1),va,ptr,n,p,marker});};
    auto menu=phases[0],game=phases[1],transition=phases[2],movie=phases[3];
    add(menu,0,0,0,true);add(menu,0x11001,0x200000,4096);
    add(game,0,0,0,true);add(game,0x11001,0x300000,8192);add(game,0x1100d,0x400000,16384);
    add(game,0x11001,0,1024);add(transition,0,0,0,true);add(transition,0x11007,0x200000,0);
    add(transition,0x11013,0x400000,0);add(movie,0,0,0,true);add(movie,0x11001,0x200000,4096);
    add(movie,0x11007,0x300000,0);
    auto r=analyze_lifetimes(x,scope,t,phases);
    check(r.usable&&r.pool.peak_requested==12288&&r.pool.live_requested==4096&&r.pool.failures==1,"pool accounting");
    check(r.contiguous.peak_requested==16384&&r.contiguous.live_requested==0,"separate contiguous accounting");
    check(r.phases[1].pool.peak_requested==12288&&r.phases[2].pool.peak_requested==12288,"carry across phases");
    auto json=lifetime_json(r);check(json.find("2097152")==std::string::npos&&json.find("\"patch_authorized\":false")!=std::string::npos,"aggregate only");
    auto bad=t;bad.dropped_events=1;check(!analyze_lifetimes(x,scope,bad,phases).usable,"loss");
    bad=t;bad.events[3].sequence=3;check(!analyze_lifetimes(x,scope,bad,phases).usable,"sequence");
    bad=t;bad.events[3].pointer=0x200000;check(!analyze_lifetimes(x,scope,bad,phases).usable,"duplicate pointer");
    bad=t;bad.events[7].call_va=0x11013;check(!analyze_lifetimes(x,scope,bad,phases).usable,"wrong family");
    bad=t;bad.events[7].pointer=0x500000;check(!analyze_lifetimes(x,scope,bad,phases).usable,"unknown free");
    bad=t;bad.observed_sites.pop_back();check(!analyze_lifetimes(x,scope,bad,phases).usable,"partial family");
    bad=t;bad.events.resize(9);check(!analyze_lifetimes(x,scope,bad,phases).usable,"phase coverage");
    bad=t;bad.scope.configuration=id(9);check(!analyze_lifetimes(x,scope,bad,phases).usable,"identity");
    std::stop_source stop;stop.request_stop();check(!analyze_lifetimes(x,scope,t,phases,{},stop.get_token()).usable,"cancel");
}
}
int main(){try{suite();std::cout<<"native lifetime accounting passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
