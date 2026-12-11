#include "xbt/core.hpp"
#include "fixture.hpp"
#include <algorithm>
#include <iostream>
#include <random>
#include <limits>
using namespace xbt;
using namespace xbt::test;
namespace {
void require(bool b,const char* why){if(!b)throw Error(why);}
template<class F>void rejects(F f){try{f();}catch(const Error&){return;}throw Error("Expected rejection");}
Recipe recipe(std::string id,std::uint32_t va,std::uint8_t from,std::uint8_t to){return {std::move(id),va,{from},{to},{},{},{}};}
void parser(){
    auto b=fixture();Xbe x(b);
    require(x.build_type()=="retail"&&x.entry()==0x11000,"entry");
    require(x.sections().size()==3&&x.sections()[2].name==".data","sections");
    require(x.certificate()&&x.certificate()->title=="XBT"&&x.certificate()->title_id==0x4d530001,"certificate");
    require(x.kernel_library()&&x.kernel_library()->build==5849&&x.xapi_library(),"library pointers");
    require(x.imports_resolved()&&x.imports().size()==2&&x.imports()[1].ordinal==181,"thunks");
    require(x.offset(0x13300)==0x3300&&x.address(0x3300)==0x13300,"mapping");
    require(!x.offset(0x13fff,2)&&!x.offset(0x14000)&&!x.offset(0x11fff,2)&&!x.offset(0x10fff,2),"boundaries");
    require(!x.offset(0x11000,0)&&!x.offset(0x11000,std::numeric_limits<std::size_t>::max()),"overflow");
    require(hex(sha256(Bytes{'a','b','c'}))=="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","SHA256 vector");
    require(hex(section_digest(Bytes{}))=="9069ca78e7450a285173431b3e52c5c25299e473","SHA1 length prefix");
    require(json_string("a\"\\\n")=="\"a\\\"\\\\\\u000a\"","JSON escape");
    for(auto [off,val]:std::array<std::pair<std::size_t,std::uint32_t>,8>{{{0x108,0xffffffff},{0x11c,1025},{0x120,0xffffffff},{0x284,0x10000},{0x288,0xffffffff},{0x28c,0x3fff},{0x2bc,0x11000},{0x2c4,0x1000}}}){
        auto bad=b;put(bad,off,val);rejects([&]{Xbe y(bad);});
    }
    auto debug=b;put(debug,0x128,0x11000^0x94859d4b);put(debug,0x158,0x12000^0xefb1f152);require(Xbe(debug).build_type()=="debug","debug entry");
    auto invalid=b;put(invalid,0x2004,0x1234);require(!Xbe(invalid).imports_resolved(),"invalid thunk");
}
void transactions(){
    Xbe x(fixture());auto a=recipe("a",0x13300,4,2),b=recipe("b",0x13304,8,6);
    a.group=b.group="atomic";a.dependencies={"b"};b.dependencies={"a"};std::vector<Recipe> rows{a,b};
    auto tx=apply(x,x.hash(),rows);require(tx.image[0x3300]==2&&tx.image[0x3304]==6&&tx.journal.size()==3,"edits/digest");
    require(x.bytes()[0x3300]==4,"source immutable");require(restore(tx.image,tx)==fixture(),"rollback");
    auto digest=section_digest(slice(tx.image,0x3000,0x1000));require(std::equal(digest.begin(),digest.end(),tx.image.begin()+0x280+2*56+36),"digest");
    std::reverse(rows.begin(),rows.end());require(apply(x,x.hash(),rows).candidate==tx.candidate,"determinism");
    rejects([&]{apply(x,x.hash(),std::span(rows).first(1));});
    auto bad=rows;bad[0].group.clear();rejects([&]{apply(x,x.hash(),bad);});
    bad=rows;bad[0].conflicts={"a"};rejects([&]{apply(x,x.hash(),bad);});
    bad=rows;bad[0].va=0x13300;bad[0].expected={4};rejects([&]{apply(x,x.hash(),bad);});
    bad=rows;bad[0].expected={99};rejects([&]{apply(x,x.hash(),bad);});
    auto code=recipe("code",0x11000,0xc3,0x90);rejects([&]{apply(x,x.hash(),std::span(&code,1));});
    auto thunk=recipe("thunk",0x12000,0x7d,0x7e);rejects([&]{apply(x,x.hash(),std::span(&thunk,1));});
    auto wrong=x.hash();wrong[0]^=1;rejects([&]{apply(x,wrong,rows);});
    auto damaged=tx.image;damaged[0x3300]^=1;rejects([&]{restore(damaged,tx);});
}
void malformed(){
    auto b=fixture();std::mt19937 rng(2026);
    for(unsigned i=0;i<2000;++i){
        auto v=b;if(i%3==0)v.resize(rng()%v.size());else for(unsigned j=0;j<8;++j)v[rng()%0x500]=static_cast<std::uint8_t>(rng());
        std::optional<Xbe> x;try{x.emplace(std::move(v));}catch(const Error&){continue;}
        for(auto& s:x->sections()){auto o=x->offset(s.va);if(o)require(*o<x->bytes().size(),"fuzz mapping");}
    }
}
}
int main(){try{parser();transactions();malformed();std::cout<<"native core regression passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
