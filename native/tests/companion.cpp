#include "xbt/companion.hpp"
#include <algorithm>
#include <iostream>
using namespace xbt;
namespace {
void check(bool b,const char* why){if(!b)throw Error(why);}
template<class F>void rejects(F f){try{f();}catch(const Error&){return;}throw Error("Expected refusal");}
void word(Bytes& b,std::uint32_t n){for(unsigned i=0;i<4;++i)b.push_back(static_cast<std::uint8_t>(n>>(8*i)));}
void put(Bytes& b,std::size_t at,std::uint32_t n){for(unsigned i=0;i<4;++i)b.at(at+i)=static_cast<std::uint8_t>(n>>(8*i));}
Bytes record(std::uint32_t seq,std::uint32_t title=0){
    Bytes b{'X','B','T','1'};for(auto n:{0x00400001u,seq,title,15u,100u,16384u,1000u,900u,400u,300u,200u,100u,33333u,5838u,32768u})word(b,n);return b;
}
constexpr std::uint64_t session=0x1122334455667788ull;
Bytes frame(std::uint32_t seq,std::uint32_t title=0){
    Bytes b{'X','B','C','1'};for(auto v:{0x00010001u,96u,0x55667788u,0x11223344u,seq,0u,0u})word(b,v);
    auto r=record(seq,title);b.insert(b.end(),r.begin(),r.end());return b;
}
void append(Bytes& b,View v){b.insert(b.end(),v.begin(),v.end());}
Bytes seal(Bytes b){auto h=sha256(b);append(b,h);return b;}
void suite(){
    auto r=decode_companion_record(record(1));check(r.free_pages==1000&&r.frame_us==33333,"telemetry fields");
    auto invalid=record(1);put(invalid,32,1001);rejects([&]{decode_companion_record(invalid);});
    invalid=record(1);put(invalid,16,0);rejects([&]{decode_companion_record(invalid);});
    Bytes snapshot{'X','B','H','1'};word(snapshot,1);word(snapshot,2);word(snapshot,4);
    append(snapshot,record(0xffffffffu));append(snapshot,record(0));
    auto s=seal(snapshot);auto capture=decode_companion_snapshot(s);
    check(capture.records.size()==2&&capture.dropped==4,"snapshot wrap");
    for(std::size_t i=0;i<s.size();++i){auto bad=s;bad[i]^=1;rejects([&]{decode_companion_snapshot(bad);});}
    auto wrong=snapshot;put(wrong,28,1);auto wrong_sealed=seal(wrong);rejects([&]{decode_companion_snapshot(wrong_sealed);});
    auto raw=frame(7);append(raw,frame(8));check(decode_companion_capture(raw).records.size()==2,"raw capture");
    append(raw,frame(8));rejects([&]{decode_companion_capture(raw);});
    raw=frame(7);append(raw,frame(8,1));rejects([&]{decode_companion_capture(raw);});
    raw=frame(7);raw.pop_back();rejects([&]{decode_companion_capture(raw);});
    Bytes key(32);for(unsigned i=0;i<32;++i)key[i]=static_cast<std::uint8_t>(i);
    auto ack=companion_authenticated_ack(key,session,7);
    check(hex(View(ack).last(32))=="004412cc0b52cf3abe0ec90babf7c0a94ff8ca1540c3ab17ac7e67259aad6557","Companion independent ACK vector");
    // Independent JS HMAC vector for canonical telemetry packet.
    auto packet=frame(7);
    const std::string tag="ff17d52bcdb8b5d7d3ff41bdbf1c599bedc5cad592b921ca7802caa6bff43707";
    for(std::size_t i=0;i<tag.size();i+=2)packet.push_back(static_cast<std::uint8_t>(std::stoul(tag.substr(i,2),nullptr,16)));
    auto auth=decode_companion_authenticated(packet,key,session,0);
    check(auth.records.size()==1&&auth.kind==CompanionCapture::Kind::authenticated_telemetry,"authenticated capture");
    check(companion_capture_json(auth).find("\"executable_identity_verified\":false")!=std::string::npos,"no game identity promotion");
    for(std::size_t i=0;i<packet.size();++i){auto bad=packet;bad[i]^=1;rejects([&]{decode_companion_authenticated(bad,key,session,0);});}
    rejects([&]{decode_companion_authenticated(packet,key,session+1,0);});
    rejects([&]{decode_companion_authenticated(packet,key,session,1);});
    auto replay=packet;append(replay,packet);rejects([&]{decode_companion_authenticated(replay,key,session,0);});
    auto badkey=key;badkey[0]^=1;rejects([&]{decode_companion_authenticated(packet,badkey,session,0);});
    rejects([&]{companion_authenticated_ack(Bytes(32),session,7);});
}
}
int main(){try{suite();std::cout<<"native Companion wire compatibility passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
