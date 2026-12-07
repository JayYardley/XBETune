#include "xbt/payload.hpp"
#include "fixture.hpp"
#include <iostream>
#include <algorithm>
using namespace xbt;
using namespace xbt::test;
namespace {
void require(bool ok,const char* why){if(!ok)throw Error(why);}
template<class F>void rejects(F f){try{f();}catch(const Error&){return;}throw Error("Expected refusal");}
Payload record(){
    Bytes code{0xb8,5,0,4,0,0xc3};
    return {"xbt_load_enabled",sha256(Bytes{'s'}),sha256(code),code,0,{1}};
}
void tests(){
    auto p=record();auto bytes=encode_payload(p);auto q=decode_payload(bytes);
    auto r=relocate_payload(q,0x15000);
    require(r.code==Bytes({0xb8,5,0x50,1,0,0xc3})&&r.entry==0x15000,"absolute relocation");
    require(encode_payload(q)==bytes,"canonical envelope");
    auto bad=p;bad.absolute_offsets={1,1};rejects([&]{encode_payload(bad);});
    bad=p;bad.absolute_offsets={4};rejects([&]{encode_payload(bad);});
    bad=p;bad.code[1]^=1;rejects([&]{encode_payload(bad);});
    bad=p;bad.entry_name="unknown";rejects([&]{encode_payload(bad);});
    rejects([&]{relocate_payload(p,0x15001);});
    auto corrupt=bytes;corrupt[20]^=1;rejects([&]{decode_payload(corrupt);});
    corrupt=bytes;put(corrupt,88,0xffffffff);auto h=sha256(View(corrupt).first(corrupt.size()-32));
    std::copy(h.begin(),h.end(),corrupt.end()-32);rejects([&]{decode_payload(corrupt);});
    require(payload_source_hash(Bytes{'a','\r','\n'})==payload_source_hash(Bytes{'a','\n'}),"canonical source");
    rejects([&]{import_payload(Bytes(52),p.code,p.entry_name,p.source);});
    // Construct small ELF32 with one executable section, symbol table, string
    // table and R_386_32 relocation. This is independent synthetic data.
    Bytes elf(0x400);elf[0]=0x7f;str(elf,1,"ELF");elf[4]=elf[5]=elf[6]=1;
    put(elf,16,0x00030002);put(elf,20,1);put(elf,24,payload_base);
    put(elf,32,0x100);put(elf,40,52);put(elf,44,40u<<16);put(elf,48,5);
    auto section=[&](unsigned i,std::uint32_t type,std::uint32_t flags,std::uint32_t va,
                     std::uint32_t off,std::uint32_t size,std::uint32_t link,std::uint32_t info,std::uint32_t entsize){
        auto a=0x100+i*40;put(elf,a+4,type);put(elf,a+8,flags);put(elf,a+12,va);put(elf,a+16,off);
        put(elf,a+20,size);put(elf,a+24,link);put(elf,a+28,info);put(elf,a+32,4);put(elf,a+36,entsize);
    };
    section(1,1,6,payload_base,0x200,6,0,0,0);
    section(2,2,0,0,0x220,32,3,1,16);
    section(3,3,0,0,0x260,18,0,0,0);
    section(4,9,0,0,0x280,8,2,1,8);
    std::copy(p.code.begin(),p.code.end(),elf.begin()+0x200);str(elf,0x261,p.entry_name);
    put(elf,0x230,1);put(elf,0x234,payload_base);elf[0x23c]=0x12;elf[0x23e]=1;
    put(elf,0x280,payload_base+1);put(elf,0x284,0x101);
    auto linked=import_payload(elf,p.code,p.entry_name,p.source);
    require(encode_payload(linked)==bytes,"ELF metadata import");
    auto broken=elf;put(broken,0x284,0x105);rejects([&]{import_payload(broken,p.code,p.entry_name,p.source);});
    broken=elf;broken[0x23e]=0;rejects([&]{import_payload(broken,p.code,p.entry_name,p.source);});
    broken=elf;put(broken,0x100+40+8,7);rejects([&]{import_payload(broken,p.code,p.entry_name,p.source);});
}
}
int main(){try{tests();std::cout<<"native payload regression passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
