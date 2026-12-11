#include "xbt/analysis.hpp"
#include "xbt/cache.hpp"
#include "xbt/research.hpp"
#include "fixture.hpp"
#include <chrono>
#include <iostream>
#include <algorithm>
using namespace xbt;
using namespace xbt::test;
int main(){
    try{
        // A 256 KiB reachable synthetic code section. Not a commercial game
        // or representative proof of real-title speed.
        auto b=fixture();constexpr std::uint32_t n=256*1024;
        b.resize(n+0x3000);
        std::fill(b.begin()+0x1000,b.begin()+0x1000+n,0x90);
        b[0x1000+n-1]=0xc3;
        put(b,0x10c,n+0x4000);
        put(b,0x288,n);put(b,0x290,n);
        put(b,0x280+56+4,0x11000+n);put(b,0x280+56+12,0x1000+n);
        put(b,0x280+112+4,0x12000+n);put(b,0x280+112+12,0x2000+n);
        put(b,0x158,(0x11000+n)^0x5b6d40b6);
        Xbe x(std::move(b));
        for(int i=0;i<3;++i){
            auto start=std::chrono::steady_clock::now();auto a=analyze(x);
            auto us=std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now()-start).count();
            if(a.instructions.size()!=n||a.budget_exhausted||a.cancelled)throw Error("Benchmark incomplete");
            std::cout<<"synthetic analysis "<<a.instructions.size()<<" instructions in "<<us<<" us\n";
        }
        AnalysisCache cache;
        auto a=cache.get(x);
        auto start=std::chrono::steady_clock::now();
        for(int i=0;i<10000;++i)if(cache.get(x)!=a)throw Error("Cache benchmark identity differs");
        auto ns=std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now()-start).count();
        std::cout<<"synthetic cache lookup average "<<ns/10000<<" ns, builds "<<cache.stats().builds<<", retained "<<cache.stats().retained_bytes<<" bytes\n";
        auto serial=research(x,*a,false),parallel=research(x,*a,true);
        if(research_json(serial)!=research_json(parallel))throw Error("Parallel benchmark output differs");
        return 0;
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
