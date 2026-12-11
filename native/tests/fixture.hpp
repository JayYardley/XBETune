#pragma once
#include "xbt/core.hpp"
#include <algorithm>
namespace xbt::test {
inline void put(Bytes& b,std::size_t o,std::uint32_t v){for(unsigned i=0;i<4;++i)b.at(o+i)=static_cast<std::uint8_t>(v>>(8*i));}
inline void str(Bytes& b,std::size_t o,const std::string& s){std::copy(s.begin(),s.end(),b.begin()+static_cast<std::ptrdiff_t>(o));}
inline Bytes fixture(){
    Bytes b(0x4000);str(b,0,"XBEH");put(b,0x104,0x10000);put(b,0x108,0x1000);put(b,0x10c,0x4800);put(b,0x118,0x10178);
    put(b,0x11c,3);put(b,0x120,0x10280);put(b,0x128,0x11000^0xa8fc57ab);
    put(b,0x158,0x12000^0x5b6d40b6);put(b,0x160,2);put(b,0x164,0x10400);put(b,0x168,0x10400);put(b,0x16c,0x10410);
    put(b,0x178,0x1d0);put(b,0x180,0x4d530001);b[0x184]='X';b[0x186]='B';b[0x188]='T';
    for(unsigned i=0;i<3;++i){
        auto h=0x280+i*56,raw=(i+1)*0x1000;
        put(b,h,i==0?6:i==1?2:3);put(b,h+4,0x10000+raw);put(b,h+8,i==2?0x1800:0x1000);put(b,h+12,raw);put(b,h+16,0x1000);
        put(b,h+20,0x10340+i*8);str(b,0x340+i*8,i==0?".text":i==1?".rdata":".data");
    }
    str(b,0x400,"XBOXKRNL");put(b,0x408,1);put(b,0x40c,5849);str(b,0x410,"XAPILIB");put(b,0x418,1);put(b,0x41c,5849);
    b[0x1000]=0xc3;put(b,0x2000,0x8000007d);put(b,0x2004,0x800000b5);b[0x3300]=4;b[0x3304]=8;return b;
}
}
