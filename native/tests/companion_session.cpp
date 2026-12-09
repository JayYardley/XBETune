#include "xbt/companion_session.hpp"
#include "fixture.hpp"
#include <algorithm>
#include <iostream>
#include <chrono>
using namespace xbt;
namespace {
void check(bool b,const char* why){if(!b)throw Error(why);}
template<class F>void rejects(F f){try{f();}catch(const Error&){return;}throw Error("Expected refusal");}
void word(Bytes& b,std::uint32_t n){for(unsigned i=0;i<4;++i)b.push_back(static_cast<std::uint8_t>(n>>(8*i)));}
void append(Bytes& b,View v){b.insert(b.end(),v.begin(),v.end());}
constexpr std::uint64_t session=0x1122334455667788ull;
Bytes packet(std::uint32_t seq){
    Bytes b{'X','B','C','1'};for(auto v:{0x00010001u,96u,0x55667788u,0x11223344u,seq,0u,0u})word(b,v);
    b.insert(b.end(),{'X','B','T','1'});
    for(auto v:{0x00400001u,seq,0x4d530001u,15u,100u,16384u,1000u,900u,400u,300u,200u,100u,33333u,5838u,32768u})word(b,v);
    // Independent Node crypto HMAC vectors, compatible with Companion.
    std::string tag=seq==7?"895b16d50ab3903f1e3c3ef2ef32ab6d226fc1d3991f3675d305e04c4bbc753b":
        seq==8?"665e092b9fa889b6434c1b35adbe1abf485ba7a5a2eb014488ba7dfaa2dc695a":
        seq==0xffffffffu?"2dd51261be0237e0d36199a321ac12a6b5b8f802b5a0b5c2dcfb564a630198e5":
        "8c6bffcf334ca898ede59563d98cb2156393879ac12d746afd6bdb5ca66df835";
    for(std::size_t i=0;i<tag.size();i+=2)b.push_back(static_cast<std::uint8_t>(std::stoul(tag.substr(i,2),nullptr,16)));return b;
}
struct Fake final:CompanionChannel{
    Bytes input,acks;
    std::size_t pos=0,chunk=3;
    bool fail_send=false;
    unsigned sends=0;
    std::size_t read(std::span<std::uint8_t> b,CompanionDeadline,std::stop_token)override{
        auto n=std::min({b.size(),chunk,input.size()-pos});std::copy_n(input.begin()+static_cast<std::ptrdiff_t>(pos),n,b.begin());pos+=n;return n;
    }
    void send(View b,CompanionDeadline,std::stop_token)override{
        if(fail_send)throw Error("fixture send failure");++sends;append(acks,b);
    }
};
void suite(){
    Xbe original(xbt::test::fixture());auto altered=xbt::test::fixture();altered[0x3300]=9;Xbe candidate(altered);
    auto scope=companion_scope(original,candidate,Bytes{'i'},Bytes{'h'},"nested/default.xbe",session,sha256(Bytes{'r'}));
    check(scope.title_id==0x4d530001u&&scope.source!=scope.candidate,"local source/candidate identity");
    Bytes key(32);for(unsigned i=0;i<32;++i)key[i]=static_cast<std::uint8_t>(i);
    Fake f;f.input=packet(7);append(f.input,packet(8));
    auto r=receive_companion(f,scope,key);
    check(r.end==CompanionEnd::eof&&r.acknowledgements==2&&r.packets==f.input&&f.sends==2,"fragmented stream");
    auto ack=companion_authenticated_ack(key,session,7);append(ack,companion_authenticated_ack(key,session,8));check(f.acks==ack,"exact ACKs");
    auto report=encode_companion_report(r,key);auto decoded=decode_companion_report(report,scope,key);
    check(decoded.packets==r.packets&&decoded.scope==scope,"report roundtrip");
    auto json=scoped_companion_json(decoded,key);check(json.find("\"configuration_consumption_verified\":false")!=std::string::npos&&
        json.find("\"patch_authorized\":false")!=std::string::npos,"no authority");
    auto wrong=scope;wrong.configuration[0]^=1;rejects([&]{decode_companion_report(report,wrong,key);});
    wrong=scope;wrong.relative_xbe="other/default.xbe";rejects([&]{decode_companion_report(report,wrong,key);});
    wrong=scope;wrong.relative_xbe="../default.xbe";rejects([&]{decode_companion_report(report,wrong,key);});
    auto bad=report;bad.back()^=1;rejects([&]{decode_companion_report(bad,scope,key);});
    Fake duplicate;duplicate.input=packet(7);append(duplicate.input,packet(7));auto d=receive_companion(duplicate,scope,key);
    check(d.end==CompanionEnd::invalid_packet&&d.acknowledgements==1&&d.packets.size()==128,"duplicate no ACK");
    Fake corrupt;corrupt.input=packet(7);auto p=packet(8);p.back()^=1;append(corrupt.input,p);
    d=receive_companion(corrupt,scope,key);check(d.end==CompanionEnd::invalid_packet&&d.acknowledgements==1,"authenticated prefix retained");
    Fake truncated;truncated.input=packet(7);p=packet(8);p.pop_back();append(truncated.input,p);
    d=receive_companion(truncated,scope,key);check(d.end==CompanionEnd::transport_error&&d.acknowledgements==1,"partial frame");
    Fake failed;failed.input=packet(7);failed.fail_send=true;d=receive_companion(failed,scope,key);
    check(d.end==CompanionEnd::transport_error&&!d.acknowledgements&&d.packets.size()==128,"ACK failure retains record");
    check(decode_companion_report(encode_companion_report(d,key),scope,key).packets.size()==128,"partial report roundtrip");
    Fake wrap;wrap.input=packet(0xffffffffu);append(wrap.input,packet(0));check(receive_companion(wrap,scope,key).acknowledgements==2,"sequence wrap");
    Fake cancelled;std::stop_source stop;stop.request_stop();check(receive_companion(cancelled,scope,key,stop.get_token()).end==CompanionEnd::cancelled,"cancel");
    auto temp=std::filesystem::temp_directory_path()/("xbt-companion-session-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    try{export_companion_report(temp,r,key);check(verify_companion_report(temp,scope,key).packets==r.packets,"persistent report");
        rejects([&]{export_companion_report(temp,r,key);});std::filesystem::remove_all(temp);
    }catch(...){std::filesystem::remove_all(temp);throw;}
}
}
int main(){try{suite();std::cout<<"native Companion session passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
