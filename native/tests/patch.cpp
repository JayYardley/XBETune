#include "xbt/patch.hpp"
#include "fixture.hpp"
#include <iostream>
#include <algorithm>
using namespace xbt;
using namespace xbt::test;
namespace {
void require(bool v,const char* s){if(!v)throw Error(s);}
template<class F>void rejects(F f){try{f();}catch(const Error&){return;}throw Error("Expected refusal");}
void code(Bytes& b,const Bytes& v){std::copy(v.begin(),v.end(),b.begin()+0x1000);}
Recipe r(std::uint32_t va,Bytes before,Bytes after){return {"edit",va,std::move(before),std::move(after),{}, {}, {}};}
void changes(){
    auto b=fixture();
    // MOV EAX,640; PUSH 3; CMP [EBP+0x14],3; RET
    code(b,{0xb8,0x80,2,0,0,0x6a,3,0x83,0x7d,0x14,3,0xc3});
    Xbe x(b);
    auto a=r(0x11000,{0xb8,0x80,2,0,0},{0xb8,0,5,0,0});
    auto c=r(0x11005,{0x6a,3},{0x6a,10});c.id="copy";
    auto d=r(0x11007,{0x83,0x7d,0x14,3},{0x83,0x7d,0x14,0});d.id="selector";
    a.group=c.group=d.group="movie";a.dependencies={"copy","selector"};c.dependencies={"edit","selector"};d.dependencies={"edit","copy"};
    std::vector<Recipe> rows{a,c,d};
    auto tx=apply_immediate_experiment(x,x.hash(),rows);
    require(tx.image[0x1002]==5&&tx.image[0x1006]==10&&tx.image[0x100a]==0,"new immediates");
    require(x.bytes()[0x1002]==2&&restore(tx.image,tx)==b,"immutable source and rollback");
    require(Xbe(tx.image).hash()==tx.candidate,"candidate SHA");
    std::reverse(rows.begin(),rows.end());
    require(apply_immediate_experiment(x,x.hash(),rows).candidate==tx.candidate,"order independence");
    rejects([&]{apply(x,x.hash(),rows);});
    rejects([&]{apply_immediate_experiment(x,x.hash(),std::span(rows).first(1));});
    auto invalid=a;invalid.group.clear();invalid.dependencies.clear();
    invalid.replacement[0]=0xb9;rejects([&]{apply_immediate_experiment(x,x.hash(),std::span(&invalid,1));});
    invalid=a;invalid.dependencies.clear();invalid.replacement={0xb8,0,0x40,1,0}; // zero-fill VA
    rejects([&]{apply_immediate_experiment(x,x.hash(),std::span(&invalid,1));});
    auto interior=r(0x11001,{0x80,2,0,0},{0,5,0,0});
    rejects([&]{apply_immediate_experiment(x,x.hash(),std::span(&interior,1));});
    std::stop_source stop;stop.request_stop();rejects([&]{apply_immediate_experiment(x,x.hash(),rows,{},stop.get_token());});
    Limits lim;lim.instructions=1;rejects([&]{apply_immediate_experiment(x,x.hash(),rows,lim);});
    auto journal=encode_journal(tx);auto decoded=decode_journal(journal);
    require(decoded.image.empty()&&restore(tx.image,decoded)==b,"portable journal round trip");
    std::reverse(tx.journal.begin(),tx.journal.end());
    require(encode_journal(tx)==journal,"canonical journal order");
    auto corrupted=journal;corrupted[20]^=1;rejects([&]{decode_journal(corrupted);});
    corrupted=journal;corrupted.pop_back();rejects([&]{decode_journal(corrupted);});
    // A correctly recomputed envelope checksum does not legitimize bad spans.
    corrupted=journal;put(corrupted,80,0xffffffff);auto h=sha256(View(corrupted).first(corrupted.size()-32));
    std::copy(h.begin(),h.end(),corrupted.end()-32);rejects([&]{decode_journal(corrupted);});
    auto tampered=tx.image;tampered.back()^=1;rejects([&]{restore(tampered,decoded);});
}
void refused(){
    auto b=fixture();
    auto test=[&](Bytes bytes,Recipe edit){auto image=b;code(image,bytes);Xbe x(image);rejects([&]{apply_immediate_experiment(x,x.hash(),std::span(&edit,1));});};
    test({0x66,0x6a,3,0xc3},r(0x11000,{0x66,0x6a,3},{0x66,0x6a,10}));
    test({0xbc,1,0,0,0,0xc3},r(0x11000,{0xbc,1,0,0,0},{0xbc,2,0,0,0}));
    test({0xeb,0,0xc3},r(0x11000,{0xeb,0},{0xeb,1}));
    test({0x6a,3,0xff,0xe0},r(0x11000,{0x6a,3},{0x6a,10}));
    test({0x6a,3,0x75,0xfd,0xc3},r(0x11000,{0x6a,3},{0x6a,10}));
    test({0x6a,3,0xb8,0,0x10,1,0,0xc3},r(0x11000,{0x6a,3},{0x6a,10}));
    // Unreachable bytes cannot be made eligible by submitting them as a recipe.
    test({0xc3,0x6a,3,0xc3},r(0x11001,{0x6a,3},{0x6a,10}));
    // Normal kernel call through exact import slot is allowed structurally.
    code(b,{0x6a,3,0xff,0x15,0,0x20,1,0,0xc3});Xbe x(b);
    auto edit=r(0x11000,{0x6a,3},{0x6a,10});
    require(apply_immediate_experiment(x,x.hash(),std::span(&edit,1)).image[0x1001]==10,"kernel call");
}
}
int main(){try{changes();refused();std::cout<<"native immediate and journal regression passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
