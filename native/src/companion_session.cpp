#include "xbt/companion_session.hpp"
#include <algorithm>
#include <fstream>
#include <sstream>
namespace xbt {
namespace {
constexpr std::size_t packet_bytes=128,max_packets=4096,max_report=packet_bytes*max_packets+2048;
using Clock=std::chrono::steady_clock;
void require(bool b,const char* why){if(!b)throw Error(why);}
bool nonzero(View h){return std::any_of(h.begin(),h.end(),[](auto v){return v!=0;});}
bool eq(View a,View b){return a.size()==b.size()&&std::equal(a.begin(),a.end(),b.begin());}
void word(Bytes& b,std::uint32_t v){for(unsigned i=0;i<4;++i)b.push_back(static_cast<std::uint8_t>(v>>(8*i)));}
void scope_gate(const CompanionScope& s){
    require(nonzero(s.source)&&nonzero(s.candidate)&&nonzero(s.configuration)&&nonzero(s.hardware_profile)&&
        nonzero(s.run_id)&&s.session&&s.title_id&&!s.relative_xbe.empty()&&s.relative_xbe.size()<=1024&&
        s.relative_xbe.ends_with(".xbe"),"Invalid Companion experiment identity");
    std::size_t start=0;
    while(start<s.relative_xbe.size()){
        auto end=s.relative_xbe.find('/',start);if(end==std::string::npos)end=s.relative_xbe.size();
        auto part=std::string_view(s.relative_xbe).substr(start,end-start);
        require(!part.empty()&&part!="."&&part!="..","Invalid Companion relative path");
        for(unsigned char c:part)require(c>=32&&c!=127&&c!=':'&&c!=92&&!(c>='A'&&c<='Z'),"Noncanonical Companion path");
        start=end+1;
    }
}
Bytes prefix(const CompanionScope& s){
    scope_gate(s);
    Bytes b{'X','B','T','R','E','P',1,0};
    for(auto& h:{s.source,s.candidate,s.configuration,s.hardware_profile,s.run_id})b.insert(b.end(),h.begin(),h.end());
    word(b,static_cast<std::uint32_t>(s.session));word(b,static_cast<std::uint32_t>(s.session>>32));word(b,s.title_id);
    word(b,static_cast<std::uint32_t>(s.relative_xbe.size()));b.insert(b.end(),s.relative_xbe.begin(),s.relative_xbe.end());return b;
}
void key_gate(View key){require(key.size()==32&&nonzero(key),"Invalid Companion key");}
bool ordered(std::uint32_t a,std::uint32_t b){auto d=b-a;return d&&d<0x80000000u;}
const char* end_name(CompanionEnd e){
    switch(e){
    case CompanionEnd::eof:return "peer_closed";
    case CompanionEnd::limit:return "record_limit";
    case CompanionEnd::transport_error:return "transport_interrupted";
    case CompanionEnd::invalid_packet:return "invalid_packet";
    case CompanionEnd::cancelled:return "cancelled";
    }
    throw Error("Invalid Companion report end status");
}
std::optional<CompanionCapture> validate(const ScopedCompanionReport& r,View key){
    scope_gate(r.scope);key_gate(key);(void)end_name(r.end);
    require(r.packets.size()%packet_bytes==0&&r.packets.size()/packet_bytes<=max_packets,"Invalid Companion report record count");
    auto n=r.packets.size()/packet_bytes;
    require(r.acknowledgements<=n&&n-r.acknowledgements<=1,"Invalid Companion ACK count");
    if(r.end==CompanionEnd::limit)require(n==max_packets&&r.acknowledgements==n,"Incomplete Companion limit report");
    if(r.end==CompanionEnd::eof||r.end==CompanionEnd::invalid_packet)require(r.acknowledgements==n&&n<max_packets,"Invalid Companion terminal report");
    if(!n)return {};
    return decode_companion_authenticated(r.packets,key,r.scope.session,r.scope.title_id);
}
}
CompanionScope companion_scope(const Xbe& original,const Xbe& candidate,View ini,View hardware,
        std::string relative,std::uint64_t session,const Sha256& run){
    require(original.certificate()&&candidate.certificate()&&original.certificate()->title_id&&
        original.certificate()->title_id==candidate.certificate()->title_id,"Companion local title identity differs");
    require(!ini.empty()&&ini.size()<=256u*1024u&&!hardware.empty()&&hardware.size()<=65536,"Invalid local configuration or hardware profile");
    CompanionScope s{original.hash(),candidate.hash(),sha256(ini),sha256(hardware),run,std::move(relative),session,original.certificate()->title_id};
    scope_gate(s);return s;
}
ScopedCompanionReport receive_companion(CompanionChannel& channel,const CompanionScope& scope,View key,std::stop_token stop){
    scope_gate(scope);key_gate(key);
    ScopedCompanionReport out;out.scope=scope;
    out.packets.reserve(max_packets*packet_bytes);
    std::array<std::uint8_t,packet_bytes> packet{};
    std::optional<std::uint32_t> previous;std::uint32_t dropped=0;
    const auto overall=Clock::now()+std::chrono::minutes(20);
    auto interrupted=[&]{out.end=stop.stop_requested()?CompanionEnd::cancelled:CompanionEnd::transport_error;};
    for(std::size_t i=0;i<max_packets;++i){
        if(stop.stop_requested()||Clock::now()>=overall){interrupted();return out;}
        auto deadline=std::min(overall,Clock::now()+std::chrono::seconds(3));
        std::size_t used=0;
        try{
            while(used<packet.size()){
                if(stop.stop_requested()||Clock::now()>=deadline)throw Error("Companion receive expired");
                auto n=channel.read(std::span(packet).subspan(used),deadline,stop);
                require(n<=packet.size()-used,"Companion channel returned invalid length");
                if(!n){
                    if(stop.stop_requested()||Clock::now()>=deadline||used)interrupted();else out.end=CompanionEnd::eof;
                    return out;
                }
                used+=n;
            }
            if(stop.stop_requested()||Clock::now()>=deadline)throw Error("Companion receive expired");
        }catch(const Error&){interrupted();return out;}
        CompanionCapture decoded;
        try{
            decoded=decode_companion_authenticated(packet,key,scope.session,scope.title_id);
            auto seq=decoded.records.front().sequence;
            require(!previous||(ordered(*previous,seq)&&decoded.dropped>=dropped),"Stale Companion packet");
            previous=seq;dropped=decoded.dropped;
        }catch(const Error&){out.end=CompanionEnd::invalid_packet;return out;}
        // Retain valid bytes before ACK. Failed send leaves the last
        // authenticated packet in a partial report, not a claimed ACK.
        out.packets.insert(out.packets.end(),packet.begin(),packet.end());
        auto ack=companion_authenticated_ack(key,scope.session,*previous);
        try{
            if(stop.stop_requested()||Clock::now()>=overall)throw Error("Companion ACK expired");
            auto end=std::min(overall,Clock::now()+std::chrono::seconds(3));
            channel.send(ack,end,stop);
            ++out.acknowledgements;
        }catch(const Error&){interrupted();return out;}
    }
    out.end=CompanionEnd::limit;return out;
}
Bytes encode_companion_report(const ScopedCompanionReport& r,View key){
    (void)validate(r,key);
    auto b=prefix(r.scope);word(b,static_cast<std::uint32_t>(r.end));word(b,r.acknowledgements);
    word(b,static_cast<std::uint32_t>(r.packets.size()/packet_bytes));b.insert(b.end(),r.packets.begin(),r.packets.end());
    auto h=sha256(b);b.insert(b.end(),h.begin(),h.end());return b;
}
ScopedCompanionReport decode_companion_report(View b,const CompanionScope& expected,View key){
    auto p=prefix(expected);key_gate(key);
    require(b.size()>=p.size()+44&&b.size()<=max_report&&eq(b.first(p.size()),p),"Companion report scope differs");
    require(eq(sha256(b.first(b.size()-32)),b.last(32)),"Companion report checksum differs");
    auto off=p.size();auto n=u32(b,off+8);
    require(n<=max_packets&&b.size()==off+12+packet_bytes*n+32,"Invalid Companion report extent");
    ScopedCompanionReport r;r.scope=expected;r.end=static_cast<CompanionEnd>(u32(b,off));r.acknowledgements=u32(b,off+4);
    auto raw=b.subspan(off+12,packet_bytes*n);r.packets.assign(raw.begin(),raw.end());
    (void)validate(r,key);return r;
}
void export_companion_report(const std::filesystem::path& dir,const ScopedCompanionReport& r,View key){
    auto b=encode_companion_report(r,key);
    require(!std::filesystem::exists(dir)&&!std::filesystem::is_symlink(dir)&&std::filesystem::create_directory(dir),"Choose fresh Companion report directory");
    auto path=dir/"capture.xbtr";
    std::ofstream f(path,std::ios::binary|std::ios::out);
    require(bool(f)&&bool(f.write(reinterpret_cast<const char*>(b.data()),static_cast<std::streamsize>(b.size()))),"Companion report write failed");
    f.close();require(bool(f)&&eq(load(path),b),"Companion report readback differs");
    (void)verify_companion_report(dir,r.scope,key);
}
ScopedCompanionReport verify_companion_report(const std::filesystem::path& dir,const CompanionScope& s,View key){
    auto p=dir/"capture.xbtr";
    require(!std::filesystem::is_symlink(dir)&&std::filesystem::is_directory(dir)&&!std::filesystem::is_symlink(p)&&
        std::filesystem::is_regular_file(p)&&std::filesystem::file_size(p)<=max_report,"Missing or oversized Companion report");
    return decode_companion_report(load(p),s,key);
}
std::string scoped_companion_json(const ScopedCompanionReport& r,View key){
    auto capture=validate(r,key);
    std::ostringstream o;
    o<<"{\"schema\":\"xbetune-native-companion-session-v1\",\"end\":"<<json_string(end_name(r.end))
     <<",\"source_sha256\":\""<<hex(r.scope.source)<<"\",\"intended_candidate_sha256\":\""<<hex(r.scope.candidate)
     <<"\",\"intended_configuration_sha256\":\""<<hex(r.scope.configuration)<<"\",\"hardware_profile_sha256\":\""<<hex(r.scope.hardware_profile)
     <<"\",\"run_id\":\""<<hex(r.scope.run_id)<<"\",\"relative_xbe\":"<<json_string(r.scope.relative_xbe)
     <<",\"title_id\":"<<r.scope.title_id<<",\"acknowledgements_sent\":"<<r.acknowledgements
     <<",\"host_scope_matched\":true,\"executable_identity_verified\":false,\"configuration_consumption_verified\":false"
     <<",\"run_freshness_verified\":false,\"phase_verified\":false,\"patch_authorized\":false,\"capture\":";
    if(capture)o<<companion_capture_json(*capture);else o<<"null";
    o<<'}';return o.str();
}
}
