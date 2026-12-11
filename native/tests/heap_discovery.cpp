#include "xbt/heap_discovery.hpp"
#include "fixture.hpp"
#include <iostream>
using namespace xbt;
using namespace xbt::test;
namespace {
void require(bool b,const char* msg){if(!b)throw Error(msg);}
template<class F>void rejects(F f){try{f();}catch(const Error&){return;}throw Error("Expected refusal");}
void suite(){
    auto b=fixture();
    // Separate patterns, all mapped and entry-reachable; no runtime claims.
    const Bytes instructions{
        0x90,0x68,0,0,0,2,0xff,0x15,0,0x20,1,0, // immediate pool
        0xb8,0,0,0x40,0,0x50,0xff,0x15,4,0x20,1,0, // register contiguous
        0xc7,0x05,0,0x33,1,0,0,0,0x80,0, // global writer
        0xff,0x35,0,0x33,1,0,0xff,0x15,0,0x20,1,0, // global load
        0x50,0xff,0x15,8,0x20,1,0, // release
        0x51,0xff,0x15,0,0x20,1,0, // unknown allocation
        0xc3};
    std::copy(instructions.begin(),instructions.end(),b.begin()+0x1000);
    put(b,0x2000,0x8000000e);put(b,0x2004,0x800000a5);put(b,0x2008,0x80000011);
    put(b,0x3300,4u*1024u*1024u);Xbe x(b);auto a=analyze(x);auto h=discover_heaps(x,a);
    require(h.allocation_count==4&&h.release_count==1&&h.unknown_size_count==1,"inventory counts");
    require(h.allocations.front().reviewable_direct_push&&h.allocations.front().nominal_bytes==32u*1024u*1024u,"immediate research lead");
    require(h.globals.size()==1&&h.globals[0].constant_bytes==8u*1024u*1024u&&h.globals[0].constant_writers.size()==1,"global writer");
    require(h.globals[0].initial_bytes==4u*1024u*1024u&&h.globals[0].other_references==1,"initial value separate");
    require(std::any_of(h.allocations.begin(),h.allocations.end(),[](auto& l){return l.size_kind==SizeKind::register_immediate&&l.nominal_bytes==4u*1024u*1024u;}),"register producer");
    require(heap_discovery_json(h).find("\"patch_authorized\":false")!=std::string::npos,"research only");
    auto mismatch=a;mismatch.source[0]^=1;rejects([&]{discover_heaps(x,mismatch);});
    std::stop_source stop;stop.request_stop();require(discover_heaps(x,a,stop.get_token()).cancelled,"cancellation");
    Limits small;small.instructions=1;require(discover_heaps(x,analyze(x,small)).analysis_incomplete,"budget incomplete");
    // Relative call to exact decoded JMP [import] thunk.
    b=fixture();const Bytes thunk_game{0x90,0x68,0,0,0,2,0xe8,0x15,0,0,0,0xc3};
    std::copy(thunk_game.begin(),thunk_game.end(),b.begin()+0x1000);
    const Bytes thunk{0xff,0x25,0,0x20,1,0};std::copy(thunk.begin(),thunk.end(),b.begin()+0x1020);
    put(b,0x2000,0x8000000e);Xbe t(b);auto tr=discover_heaps(t,analyze(t));
    require(tr.allocation_count==1&&tr.allocations[0].thunk_va==0x11020&&tr.allocations[0].nominal_bytes==32u*1024u*1024u&&!tr.allocations[0].reviewable_direct_push,"thunk lead only");
    // Branch directly to call bypasses size push, so no size attribution.
    b=fixture();const Bytes branch{0x75,5,0x68,0,0,0,2,0xff,0x15,0,0x20,1,0,0xc3};
    std::copy(branch.begin(),branch.end(),b.begin()+0x1000);put(b,0x2000,0x8000000e);Xbe y(b);
    auto blocked=discover_heaps(y,analyze(y));require(blocked.allocation_count==1&&blocked.unknown_size_count==1,"alternate entry blocks size");
}
}
int main(){try{suite();std::cout<<"native heap discovery passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
