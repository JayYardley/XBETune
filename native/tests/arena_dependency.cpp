#include "xbt/arena_dependency.hpp"
#include "xbt/pool_experiment.hpp"
#include "fixture.hpp"
#include <iostream>
using namespace xbt;
namespace {
void check(bool b,const char* why){if(!b)throw Error(why);}
template<class F>void rejects(F f){try{f();}catch(const Error&){return;}throw Error("Expected refusal");}
Sha256 id(unsigned char c){Sha256 h{};h[0]=c;return h;}
Bytes image(){
    auto b=xbt::test::fixture();
    // root call 11006, base store 1100c, TEST/JZ to final RET,
    // cursor init 11015, capacity MOV 1101a, limit store 11021,
    // bump load 11026, store 11035, free at 11041.
    const Bytes code{0x90,0x68,0,0,0,2,0xff,0x15,0,0x20,1,0,
        0xa3,0,0x33,1,0,0x85,0xc0,0x74,0x32,
        0xa3,4,0x33,1,0,0xb9,0,0,0,2,0x03,0xc1,0xa3,8,0x33,1,0,
        0xa1,4,0x33,1,0,0x03,0xc1,0x3b,0x05,8,0x33,1,0,0x77,5,0xa3,4,0x33,1,0,
        0x90,0xff,0x35,0,0x33,1,0,0xff,0x15,4,0x20,1,0,0xc3};
    std::copy(code.begin(),code.end(),b.begin()+0x1000);
    xbt::test::put(b,0x2000,0x8000000e);xbt::test::put(b,0x2004,0x80000011);return b;
}
void suite(){
    constexpr std::uint32_t MiB=1024*1024;
    Xbe x(image());auto d=discover_arena_dependencies(x,analyze(x));
    check(!d.incomplete&&d.groups.size()==1,"linked capacity");
    auto& g=d.groups.front();check(g.size_writer==0x11001&&g.limit_size_writer==0x1101a&&g.cursor_init==0x11015&&
        g.unclassified_references.empty()&&g.other_capacity_immediates.empty(),"exact group");
    MemoryScope scope{x.hash(),id(2),id(3),"game/default.xbe"};
    CapacityEvidence e{scope,g.size_writer,32*MiB,24*MiB,2*MiB,true,true,true};
    std::vector phases{MemoryPhase::menu,MemoryPhase::gameplay,MemoryPhase::transition};
    MemorySession session(e,id(4),phases);
    ArenaDependencyReview review{{scope,g.root_call,g.pointer_slot,g.cursor_slot,g.limit_slot,g.capacity_bytes,true},true,true,true};
    auto trial=generate_arena_capacity_experiment(x,session,review);
    Xbe y(trial.transaction.image);
    check(trial.cut_bytes==minimum_capacity_cut&&u32(*y.read(g.size_writer,5),1)==trial.new_capacity&&
        u32(*y.read(g.limit_size_writer,5),1)==trial.new_capacity,"atomic linked reduction");
    check(restore(y.bytes(),trial.transaction)==image(),"rollback");
    check(session.records().empty(),"no mutation");
    auto bad=review;bad.failure_path_reviewed=false;rejects([&]{generate_arena_capacity_experiment(x,session,bad);});
    PoolReview p{x.hash(),g.size_writer,g.root_call,14,true,true};rejects([&]{generate_pool_experiment(x,session,p);});
    auto b=image();b[0x1000+26]=0xb8;Xbe mismatch(b);check(discover_arena_dependencies(mismatch,analyze(mismatch)).groups.empty(),"wrong limit producer");
    b=image();b[0x1000+71]=0xb8;xbt::test::put(b,0x1000+72,32*MiB);b[0x1000+76]=0xc3;
    Xbe extra(b);auto more=discover_arena_dependencies(extra,analyze(extra));
    check(more.groups.size()==1&&more.groups.front().other_capacity_immediates.size()==1,"extra equal constant");
    check(arena_dependencies_json(d).find("\"patch_authorized\":false")!=std::string::npos,"research only");
}
}
int main(){try{suite();std::cout<<"native arena dependencies passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
