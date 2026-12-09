#include "xbt/lifetime_recorder.hpp"
#include "fixture.hpp"
#include <array>
#include <iostream>
extern "C" void xbt_lifetime_record(unsigned int*,unsigned int,unsigned int,unsigned int);
using namespace xbt;
namespace {
void check(bool b,const char* s){if(!b)throw Error(s);}
template<class F>void rejects(F f){try{f();}catch(const Error&){return;}throw Error("Expected refusal");}
View bytes(const std::array<unsigned int,1024>& s){return {reinterpret_cast<const std::uint8_t*>(s.data()),sizeof(s)};}
void suite(){
    std::array<unsigned int,1024> state{};
    xbt_lifetime_record(state.data(),0x11001,0x200000,4096);
    xbt_lifetime_record(state.data(),0x11001,0,1024);
    xbt_lifetime_record(state.data(),0x11007,0x200000,0);
    auto r=decode_lifetime_recorder(bytes(state),bytes(state));
    check(r.usable&&r.calls.size()==3&&r.calls[1].pointer==0&&r.calls[2].requested_bytes==0,"record completion");
    const std::array boundaries{LifetimeBoundary{0,MemoryPhase::menu},LifetimeBoundary{2,MemoryPhase::gameplay}};
    auto labeled=label_lifetime_calls(r,boundaries);
    check(labeled.size()==5&&labeled[3].phase_marker&&labeled.back().sequence==5,"phase labels");
    auto bad=state;bad[0]=1;check(!decode_lifetime_recorder(bytes(bad),bytes(bad)).usable,"busy");
    bad=state;bad[4]=7;check(!decode_lifetime_recorder(bytes(bad),bytes(bad)).usable,"sequence");
    bad=state;bad.back()=1;check(!decode_lifetime_recorder(bytes(bad),bytes(bad)).usable,"tail");
    check(!decode_lifetime_recorder(bytes(state),bytes(bad)).coherent,"torn snapshot");
    std::array<unsigned int,1024> full{};
    for(unsigned i=0;i<255;++i)xbt_lifetime_record(full.data(),0x11001,i+1,1);
    check(decode_lifetime_recorder(bytes(full),bytes(full)).usable,"full but not overflowed");
    xbt_lifetime_record(full.data(),0x11001,256,1);
    check(full[2]==255&&full[1]==2&&!decode_lifetime_recorder(bytes(full),bytes(full)).usable,"overflow sticky");
    std::array<unsigned int,1024> busy{};busy[0]=1;xbt_lifetime_record(busy.data(),1,2,3);
    check(busy[0]==1&&busy[1]==1&&busy[2]==0,"nonblocking contention");
    busy[0]=0;xbt_lifetime_record(busy.data(),1,2,3);check(busy[2]==0,"sticky fault stops writes");
    auto b=xbt::test::fixture();
    const Bytes code{0x90,0xff,0x15,0,0x20,1,0,0xff,0x15,4,0x20,1,0,0xc3};
    std::copy(code.begin(),code.end(),b.begin()+0x1000);
    xbt::test::put(b,0x2000,0x8000000e);xbt::test::put(b,0x2004,0x80000011);Xbe x(b);
    auto alloc=build_lifetime_wrapper(x,0x11001,0x15000,0x18000,0x16000,true);
    auto release=build_lifetime_wrapper(x,0x11007,0x15100,0x18000,0x16000,true);
    check(alloc.redirect.size()==6&&alloc.redirect.back()==0x90&&alloc.code[0]==0xff&&alloc.code[3]==4,"allocation redirect and arg copy");
    check(alloc.code[10]==0x9c&&alloc.code[11]==0x60&&alloc.code[12]==0xfc&&alloc.code[16]==40&&alloc.code[20]==32,"saved allocation args");
    check(release.code[13]==0x6a&&release.code[18]==44&&release.code[release.code.size()-2]==4,"release args and cleanup");
    rejects([&]{build_lifetime_wrapper(x,0x11001,0x15000,0x18000,0x16000,false);});
    rejects([&]{build_lifetime_wrapper(x,0x11001,0x15000,0x15000,0x16000,true);});
    rejects([&]{build_lifetime_wrapper(x,0x11002,0x15000,0x18000,0x16000,true);});
}
}
int main(){try{suite();std::cout<<"native lifetime recorder passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
