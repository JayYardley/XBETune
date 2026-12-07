#include "xbt/analysis.hpp"
#include "fixture.hpp"
#include <iostream>
#include <algorithm>
using namespace xbt;
using namespace xbt::test;
namespace {
void require(bool b,const char* why){if(!b)throw Error(why);}
Bytes sample(){
    auto b=fixture();
    // entry calls 0x11020, conditionally branches to 0x11010,
    // otherwise calls kernel import slot 0x12000 and returns.
    const Bytes code{0xe8,0x1b,0,0,0,0x75,9,0xff,0x15,0,0x20,1,0,0xc3};
    std::copy(code.begin(),code.end(),b.begin()+0x1000);
    b[0x1010]=0xc3;
    const Bytes leaf{0xa1,0,0x33,1,0,0x68,4,0x33,1,0,0x58,0xc3};
    std::copy(leaf.begin(),leaf.end(),b.begin()+0x1020);
    return b;
}
void graph(){
    Xbe x(sample());auto a=analyze(x);
    require(a.source==x.hash()&&!a.budget_exhausted&&!a.cancelled&&!a.ambiguous,"analysis status");
    require(a.instructions.size()==9&&a.functions.size()==2,"reachable decode and call root");
    require(a.instruction(0x11000)&&a.instruction(0x11000)->target==0x11020,"direct call");
    require(a.instruction(0x11005)->flow==Flow::conditional,"branch");
    require(!a.instruction(0x11001)&&a.containing(0x11001)->va==0x11000,"instruction index");
    require(a.covers(0x11000,7)&&!a.covers(0x11001,4)&&!a.covers(0x11000,6),"boundaries");
    require(a.incoming(0x12000).size()==1&&a.incoming(0x12000)[0].kind==RefKind::kernel_slot,"kernel slot");
    require(a.incoming(0x13300).size()==1&&a.incoming(0x13300)[0].kind==RefKind::absolute_memory,"absolute ref");
    require(a.incoming(0x13304).size()==1&&a.incoming(0x13304)[0].kind==RefKind::address_literal,"literal ref");
    require(a.incoming(0x11020).size()==1&&a.functions[0].partial,"unresolved indirect call");
    require(analysis_json(a)==analysis_json(analyze(x)),"deterministic analysis");
}
void bounds(){
    Xbe x(sample());Limits l;l.instructions=1;
    require(analyze(x,l).budget_exhausted,"instruction limit");
    l={};l.references=0;require(analyze(x,l).budget_exhausted,"reference limit");
    l={};l.function_visits=0;require(analyze(x,l).budget_exhausted,"function budget");
    std::stop_source stop;stop.request_stop();require(analyze(x,{},stop.get_token()).cancelled,"cancel");
    std::array<std::uint32_t,1> bad{0x11001};auto a=analyze(x,{}, {},bad);
    require(a.ambiguous&&!a.covers(0x11000,5),"interior seed");
    auto b=sample();b[0x1000]=0xeb;b[0x1001]=0xfe;Xbe loop(b);
    require(analyze(loop).instructions.size()==1,"loop termination");
    b=fixture();b[0x1000]=0xeb;b[0x1001]=0x7f;b[0x1081]=0xff;b[0x1082]=0xe0;
    require(analyze(Xbe(b)).issues.size()>=1,"computed jump");
    b=fixture();put(b,0x128,0x11fff^0xa8fc57ab);b[0x1fff]=0x0f;
    a=analyze(Xbe(b));require(a.instructions.empty()&&!a.issues.empty(),"truncated final opcode");
}
}
int main(){try{graph();bounds();std::cout<<"native analysis regression passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
