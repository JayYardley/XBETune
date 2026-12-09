#include "xbt/lifetime_ledger.hpp"
#include <array>
#include <iostream>
extern "C" void xbt_lifetime_ledger(unsigned int*,unsigned int,unsigned int,unsigned int);
using namespace xbt;
namespace {
using State=std::array<unsigned int,1024>;
View bytes(const State& s){return {reinterpret_cast<const std::uint8_t*>(s.data()),sizeof(s)};}
void check(bool b,const char* msg){if(!b)throw Error(msg);}
LedgerSnapshot decode(const State& s){return decode_lifetime_ledger(bytes(s),bytes(s));}
void suite(){
    State s{};auto start=decode(s);check(start.usable,"empty");
    for(unsigned i=0;i<10000;++i){xbt_lifetime_ledger(s.data(),14,0x200000,4096);xbt_lifetime_ledger(s.data(),17,0x200000,0);}
    auto long_run=decode(s);check(long_run.usable&&long_run.sequence==20000&&long_run.pool.live_count==0&&long_run.pool.peak_requested==4096,"reuse over history bound");
    check(ledger_progress(start,long_run)&&!ledger_progress(long_run,start),"monotonic");
    xbt_lifetime_ledger(s.data(),15,0x300000,8192);xbt_lifetime_ledger(s.data(),166,0x400000,16384);xbt_lifetime_ledger(s.data(),14,0,2048);
    auto r=decode(s);check(r.usable&&r.pool.live_requested==8192&&r.contiguous.peak_requested==16384&&r.pool.failures==1,"family totals");
    check(ledger_json(r).find("3145728")==std::string::npos,"no pointer disclosure");
    auto bad=s;bad[17]^=1;check(!decode(bad).usable,"slot sum");
    check(!decode_lifetime_ledger(bytes(s),bytes(bad)).coherent,"torn");
    bad=s;xbt_lifetime_ledger(bad.data(),171,0x300000,0);check(!decode(bad).usable&&bad[1]==16,"wrong family");
    bad=s;xbt_lifetime_ledger(bad.data(),17,0x500000,0);check(!decode(bad).usable,"unmatched");
    bad=s;xbt_lifetime_ledger(bad.data(),14,0x300000,1);check(!decode(bad).usable,"duplicate");
    bad=s;bad[0]=1;xbt_lifetime_ledger(bad.data(),14,0x500000,1);check(bad[0]==1&&bad[1]==1,"contention");
    State full{};for(unsigned i=1;i<=336;++i)xbt_lifetime_ledger(full.data(),14,i,1);
    check(decode(full).usable&&decode(full).pool.live_count==336,"full");
    xbt_lifetime_ledger(full.data(),17,1,0);xbt_lifetime_ledger(full.data(),14,337,1);
    check(decode(full).usable&&decode(full).pool.live_count==336,"slot recycle");
    xbt_lifetime_ledger(full.data(),14,338,1);check(full[1]==2&&!decode(full).usable,"overflow");
    bad={};bad[2]=0xffffffffu;xbt_lifetime_ledger(bad.data(),14,1,1);check(bad[1]==8,"saturation");
}
}
int main(){try{suite();std::cout<<"native reusable lifetime ledger passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
