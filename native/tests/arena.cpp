#include "xbt/arena.hpp"
#include "fixture.hpp"
#include <iostream>
using namespace xbt;
namespace {
void check(bool b,const char* why){if(!b)throw Error(why);}
Sha256 id(unsigned char c){Sha256 h{};h[0]=c;return h;}
Bytes image(){
    auto b=xbt::test::fixture();
    const Bytes code{
        0x90,0x68,0,0,0,2,0xff,0x15,0,0x20,1,0,0xa3,0,0x33,1,0,
        0xa1,4,0x33,1,0,0x03,0xc1,0x3b,0x05,8,0x33,1,0,0x77,5,0xa3,4,0x33,1,0,
        0x90,0xff,0x35,0,0x33,1,0,0xff,0x15,4,0x20,1,0,0xc3};
    std::copy(code.begin(),code.end(),b.begin()+0x1000);
    xbt::test::put(b,0x2000,0x8000000e);xbt::test::put(b,0x2004,0x80000011);return b;
}
void suite(){
    Xbe x(image());auto a=analyze(x);auto r=discover_arenas(x,a);
    check(!r.incomplete&&r.anchors.size()==1&&!r.anchors[0].ambiguous&&r.anchors[0].matching_family&&r.anchors[0].pointer_slot==0x13300,"root anchor");
    check(r.cursors.size()==1&&r.cursors[0].cursor_slot==0x13304&&r.cursors[0].limit_slot==0x13308,"cursor lead");
    constexpr std::uint32_t MiB=1024*1024;
    ArenaReview review{{x.hash(),id(1),id(2),"game/default.xbe"},0x11006,0x13300,0x13304,0x13308,32*MiB,true};
    const std::vector phases{MemoryPhase::menu,MemoryPhase::gameplay,MemoryPhase::transition,MemoryPhase::movie};
    std::vector<ArenaObservation> samples;unsigned char run=3;
    for(auto p:phases)for(unsigned k=0;k<2;++k){
        auto identity=id(run++);auto base=0x200000u;
        samples.push_back({x.hash(),identity,p,1,base,base+12*MiB,base+32*MiB,true});
        samples.push_back({x.hash(),identity,p,2,base,base+24*MiB,base+32*MiB,true});
    }
    auto result=summarize_arena_samples(x,review,samples,phases);
    check(result.usable&&result.sampled_peak_bytes==24*MiB&&result.phases.size()==4,"sampled peak");
    check(arena_occupancy_json(result).find("\"patch_authorized\":false")!=std::string::npos,"never authorize");
    auto bad=samples;bad.back().cursor=bad.back().limit+4;check(!summarize_arena_samples(x,review,bad,phases).usable,"out of bounds");
    bad=samples;bad.back().sequence=1;check(!summarize_arena_samples(x,review,bad,phases).usable,"sequence");
    bad=samples;bad.back().stable=false;check(!summarize_arena_samples(x,review,bad,phases).usable,"unstable");
    bad=samples;bad.resize(14);check(!summarize_arena_samples(x,review,bad,phases).usable,"independent phase runs");
    auto wrong=review;wrong.capacity_bytes=31*MiB;check(!summarize_arena_samples(x,wrong,samples,phases).usable,"root capacity");
    wrong=review;wrong.pointer_semantics_reviewed=false;check(!summarize_arena_samples(x,wrong,samples,phases).usable,"review required");
    auto b=image();xbt::test::put(b,0x2004,0x800000ab);Xbe y(b);auto incompatible=discover_arenas(y,analyze(y));
    check(incompatible.anchors.size()==1&&incompatible.anchors[0].ambiguous,"wrong release family");
    b=image();b[0x1000+30]=0x76;Xbe z(b);check(discover_arenas(z,analyze(z)).cursors.empty(),"unsupported branch");
    std::stop_source stop;stop.request_stop();check(discover_arenas(x,a,stop.get_token()).cancelled,"cancel");
}
}
int main(){try{suite();std::cout<<"native arena research passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
