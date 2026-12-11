#include "xbt/pool_experiment.hpp"
#include "fixture.hpp"
#include <chrono>
#include <fstream>
#include <iostream>
using namespace xbt;
namespace fs=std::filesystem;
namespace {
void check(bool b,const char* s){if(!b)throw Error(s);}
template<class F>void rejects(F f){try{f();}catch(const Error&){return;}throw Error("Expected refusal");}
Sha256 id(unsigned char x){Sha256 h{};h[0]=x;return h;}
constexpr std::uint32_t MiB=1024*1024;
const std::vector phases{MemoryPhase::menu,MemoryPhase::gameplay,MemoryPhase::transition,MemoryPhase::movie};
Bytes image(){
    auto b=xbt::test::fixture();
    // NOP; PUSH 32 MiB; CALL [kernel slot]; RET. Exact synthetic size arg.
    const Bytes code{0x90,0x68,0,0,0,2,0xff,0x15,0,0x20,1,0,0xc3};
    std::copy(code.begin(),code.end(),b.begin()+0x1000);xbt::test::put(b,0x2000,0x8000000e);return b;
}
struct Temp{
    fs::path p;
    Temp(){auto n=std::chrono::steady_clock::now().time_since_epoch().count();
        p=fs::temp_directory_path()/("xbt-pool-"+std::to_string(n));check(fs::create_directory(p),"temp");}
    ~Temp(){std::error_code e;fs::remove_all(p,e);}
};
void suite(){
    auto b=image();Xbe x(b);
    CapacityEvidence e{{x.hash(),id(2),id(3),"game/default.xbe"},0x11001,32*MiB,24*MiB,2*MiB,true,true,true};
    MemorySession s(e,id(4),phases);PoolReview r{x.hash(),0x11001,0x11006,14,true,true};
    auto result=generate_pool_experiment(x,s,r);
    check(result.cut_bytes==minimum_capacity_cut&&result.new_capacity==32*MiB-minimum_capacity_cut,"bounded reduction");
    check(u32(result.transaction.image,0x1002)==result.new_capacity&&restore(result.transaction.image,result.transaction)==b,"exact rollback");
    check(s.records().empty(),"no raw diagnostic identity promotion");
    auto bad=r;bad.ordinal=15;rejects([&]{generate_pool_experiment(x,s,bad);});
    bad=r;bad.ownership_reviewed=false;rejects([&]{generate_pool_experiment(x,s,bad);});
    bad=r;bad.call_va++;rejects([&]{generate_pool_experiment(x,s,bad);});
    bad=r;bad.source=id(9);rejects([&]{generate_pool_experiment(x,s,bad);});
    Temp temp;auto orig=temp.p/"original.xbe";{std::ofstream f(orig,std::ios::binary);f.write(reinterpret_cast<const char*>(b.data()),static_cast<std::streamsize>(b.size()));}
    auto out=temp.p/"trial";export_pool_experiment(orig,out,s,r);
    check(verify_pool_experiment(out,s,r).plan==result.plan&&Xbe::open(orig).hash()==x.hash(),"export readback");
    rejects([&]{export_pool_experiment(orig,out,s,r);});
    fs::remove(out/"complete.sha256");rejects([&]{verify_pool_experiment(out,s,r);});
    auto cp=temp.p/"checkpoint";save_memory_checkpoint(cp,s);
    check(encode_memory_session(load_memory_checkpoint(cp,e,id(4),phases))==encode_memory_session(s),"checkpoint storage");
    rejects([&]{save_memory_checkpoint(cp,s);});
    auto wrong=e;wrong.scope.relative_xbe="other/default.xbe";rejects([&]{load_memory_checkpoint(cp,wrong,id(4),phases);});
    fs::remove(cp/"complete.sha256");rejects([&]{load_memory_checkpoint(cp,e,id(4),phases);});
    std::stop_source stop;stop.request_stop();rejects([&]{generate_pool_experiment(x,s,r,{},stop.get_token());});
}
}
int main(){try{suite();std::cout<<"native reviewed pool experiment passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
