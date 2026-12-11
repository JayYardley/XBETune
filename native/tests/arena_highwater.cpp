#include "xbt/arena_highwater.hpp"
#include "fixture.hpp"
#include <array>
#include <iostream>
extern "C" void xbt_arena_highwater(unsigned int*,unsigned int,unsigned int,unsigned int,unsigned int);
using namespace xbt;
namespace {
using State=std::array<unsigned int,8>;
View bytes(const State& s){return {reinterpret_cast<const std::uint8_t*>(s.data()),sizeof(s)};}
void check(bool b,const char* s){if(!b)throw Error(s);}
void suite(){
    constexpr unsigned MiB=1024*1024,base=0x200000,capacity=32*MiB;
    State s{};auto decode=[&](const State& a){return decode_arena_peak(bytes(a),bytes(a),capacity);};
    check(!decode(s).usable,"no events");
    xbt_arena_highwater(s.data(),base,base+20*MiB,base+capacity,capacity);
    auto first=decode(s);check(first.usable&&first.peak_bytes==20*MiB,"initial peak");
    xbt_arena_highwater(s.data(),base,base+28*MiB,base+capacity,capacity);
    xbt_arena_highwater(s.data(),base,base+4*MiB,base+capacity,capacity);
    auto second=decode(s);check(second.usable&&second.updates==3&&second.peak_bytes==28*MiB&&second.last_bytes==4*MiB,"peak survives reset");
    check(arena_peak_progress(first,second)&&!arena_peak_progress(second,first),"monotonic");
    auto bad=s;bad[3]=capacity+1;check(!decode(bad).usable,"bad peak");
    check(!decode_arena_peak(bytes(s),bytes(bad),capacity).coherent,"torn");
    bad=s;xbt_arena_highwater(bad.data(),base,base+capacity+1,base+capacity,capacity);check(bad[1]==4&&!decode(bad).usable,"range");
    bad=s;xbt_arena_highwater(bad.data(),base+4,base+4,base+4+capacity,capacity);check(bad[1]==16,"relocated arena");
    bad=s;bad[0]=1;xbt_arena_highwater(bad.data(),base,base,base+capacity,capacity);check(bad[1]==1,"nonblocking");
    bad=s;bad[2]=0xffffffffu;xbt_arena_highwater(bad.data(),base,base,base+capacity,capacity);check(bad[1]==8,"saturation");
    check(arena_peak_json(second).find("\"patch_authorized\":false")!=std::string::npos,"not authorized");
}
}
int main(){try{suite();std::cout<<"native arena highwater passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
