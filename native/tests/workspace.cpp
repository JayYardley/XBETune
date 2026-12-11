#include "xbt/workspace.hpp"
#include "fixture.hpp"
#include <iostream>
#include <algorithm>
using namespace xbt;
using namespace xbt::test;
namespace {
void require(bool ok,const char* why){if(!ok)throw Error(why);}
template<class F>void rejects(F f){try{f();}catch(const Error&){return;}throw Error("Expected refusal");}
Bytes source(){
    auto b=fixture();put(b,0x110,0x178);put(b,0x118,0x10500);put(b,0x500,0x1d0);
    put(b,0x508,0x4d530001);b[0x50c]='X';
    for(unsigned i=0;i<3;++i){put(b,0x280+i*56+20,0x10900+i*8);str(b,0x900+i*8,i==0?".text":i==1?".rdata":".data");}
    return b;
}
Bytes raw_append(const Xbe& a,Role r,std::uint32_t bytes,std::uint32_t va){
    Bytes b(a.bytes().begin(),a.bytes().end());auto raw=static_cast<std::uint32_t>(b.size());
    auto count=static_cast<std::uint32_t>(a.sections().size());auto h=0x280+count*56;
    b.resize(b.size()+bytes);
    put(b,0x11c,count+1);put(b,0x10c,va+bytes-a.base());put(b,h,7);put(b,h+4,va);put(b,h+8,bytes);
    put(b,h+12,raw);put(b,h+16,bytes);put(b,h+20,0x10900+count*8);
    str(b,0x900+count*8,r==Role::code?".xbtcod":".xbtdat");return b;
}
void workspace(){
    std::vector<Component> parts{{"metrics",Role::code,17},{"scanout",Role::code,4096},{"state",Role::data,1024}};
    auto p=plan_workspace(parts);require(p.code_bytes==8192&&p.data_bytes==24576&&p.components[1].offset==32,"alignment");
    Xbe a(source());Xbe raw1(raw_append(a,Role::code,p.code_bytes,0x15000));
    Xbe code(normalize_allocator_output(a,raw1,Role::code,p.code_bytes));
    Xbe raw2(raw_append(code,Role::data,p.data_bytes,0x17000));
    Xbe final(normalize_allocator_output(code,raw2,Role::data,p.data_bytes));
    auto receipt=qualify_workspace(a,final,p);
    require(receipt.components[1].va==0x15020&&receipt.components[2].raw==0x6000,"placement");
    require(restore_workspace(final,receipt)==source(),"rollback");
    auto bad=p;bad.components[1].offset=16;rejects([&]{qualify_workspace(a,final,bad);});
    bad=p;bad.code_bytes=4096;rejects([&]{qualify_workspace(a,final,bad);});
    auto changed=Bytes(final.bytes().begin(),final.bytes().end());changed[0x1000]^=1;
    rejects([&]{qualify_workspace(a,Xbe(changed),p);});
    changed.assign(final.bytes().begin(),final.bytes().end());changed[0x6000]=1;
    rejects([&]{qualify_workspace(a,Xbe(changed),p);});
    changed.assign(final.bytes().begin(),final.bytes().end());put(changed,0x280+3*56,7);
    rejects([&]{qualify_workspace(a,Xbe(changed),p);});
    changed.assign(final.bytes().begin(),final.bytes().end());changed[0x50c]='Y';
    rejects([&]{qualify_workspace(a,Xbe(changed),p);});
    changed.assign(final.bytes().begin(),final.bytes().end());changed[0x280+3*56+36]^=1;
    rejects([&]{qualify_workspace(a,Xbe(changed),p);});
    changed.assign(final.bytes().begin(),final.bytes().end());put(changed,0x12c,1);
    rejects([&]{qualify_workspace(a,Xbe(changed),p);});
    auto rr=receipt;rr.original_header[0]^=1;rejects([&]{restore_workspace(final,rr);});
    std::stop_source stop;stop.request_stop();rejects([&]{qualify_workspace(a,final,p,stop.get_token());});
    auto duplicate=parts;duplicate[1].name=duplicate[0].name;rejects([&]{plan_workspace(duplicate);});
    auto large=parts;large[2].bytes=32768;rejects([&]{plan_workspace(large);});
    auto malformed=parts;malformed[2].role=static_cast<Role>(9);rejects([&]{plan_workspace(malformed);});
    auto only_code=parts;only_code.pop_back();rejects([&]{plan_workspace(only_code);});
    require(plan_workspace(parts,65536).data_bytes==57344,"64 KiB option");
}
}
int main(){try{workspace();std::cout<<"native workspace regression passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
