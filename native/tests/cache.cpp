#include "xbt/cache.hpp"
#include "xbt/research.hpp"
#include "fixture.hpp"
#include <iostream>
#include <future>
#include <barrier>
#include <algorithm>
using namespace xbt;
using namespace xbt::test;
namespace {
void require(bool b,const char* why){if(!b)throw Error(why);}
void cache(){
    Xbe x(fixture());AnalysisCache c(1024*1024,2);
    auto a=c.get(x),b=c.get(x);require(a==b&&c.stats().builds==1&&c.stats().hits==1,"cache hit");
    Limits l;l.instructions=10;require(c.get(x,l)!=a,"limits in key");
    std::array<std::uint32_t,1> seed{0x11000};auto s=c.get(x,{}, {},seed);
    require(c.stats().evictions==1&&c.stats().entries==2,"LRU capacity");
    std::array<std::uint32_t,2> dup{0x11000,0x11000};require(c.get(x,{}, {},dup)==s,"canonical seeds");
    auto changed=fixture();changed[0x3300]^=1;Xbe y(changed);
    require(c.get(y)->source!=a->source,"source key");
    std::stop_source stop;stop.request_stop();require(c.get(x,{},stop.get_token())->cancelled,"cancelled hit");
    l={};l.instructions=0;auto before=c.stats().builds;
    require(c.get(x,l)->budget_exhausted&&c.get(x,l)->budget_exhausted&&c.stats().builds==before+2,"no incomplete cache");
    c.clear();require(c.stats().entries==0&&c.stats().retained_bytes==0,"clear");
    AnalysisCache tiny(1,8);tiny.get(x);require(tiny.stats().entries==0,"byte budget");
}
void concurrent(){
    auto b=fixture();std::fill(b.begin()+0x1000,b.begin()+0x2000,0x90);b[0x1fff]=0xc3;
    Xbe x(b);AnalysisCache c;std::barrier gate(4);
    std::vector<std::future<std::shared_ptr<const Analysis>>> jobs;
    for(int i=0;i<4;++i)jobs.push_back(std::async(std::launch::async,[&]{gate.arrive_and_wait();return c.get(x);}));
    auto first=jobs[0].get();for(std::size_t i=1;i<jobs.size();++i)require(jobs[i].get()==first,"single flight identity");
    require(c.stats().builds==1&&c.stats().hits+c.stats().waits==3,"deduplicated build");
}
void inventory(){
    auto b=fixture();auto digest=section_digest(slice(b,0x1000,0x1000));
    std::copy(digest.begin(),digest.end(),b.begin()+0x280+36);
    Xbe x(b);auto a=analyze(x);auto r=research(x,a,false),p=research(x,a,true);
    require(research_json(r)==research_json(p),"parallel deterministic inventory");
    require(r.sections.size()==3&&r.sections[0].digest_matches&&r.sections[0].decoded_bytes==1,"section inventory");
    require(r.sections[2].zero_fill_bytes==0x800&&!r.sections[1].digest_matches,"storage inventory");
    std::stop_source stop;stop.request_stop();require(research(x,a,true,stop.get_token()).cancelled,"cancelled research");
    b[0x3300]^=1;Xbe y(b);bool rejected=false;
    try{research(y,a);}catch(const Error&){rejected=true;}require(rejected,"source-bound inventory");
}
}
int main(){try{cache();concurrent();inventory();std::cout<<"native cache and parallel research passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
