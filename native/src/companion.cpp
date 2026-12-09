#include "xbt/companion.hpp"
#include <algorithm>
#include <iomanip>
#include <sstream>
namespace xbt {
namespace {
constexpr std::size_t frame_limit=4096,record_size=64,header_size=32,telemetry_size=96,packet_size=128;
void require(bool b,const char* why){if(!b)throw Error(why);}
bool magic(View v,std::string_view m){return v.size()>=m.size()&&std::equal(m.begin(),m.end(),v.begin());}
bool ordered(std::uint32_t prev,std::uint32_t next){auto d=next-prev;return d&&d<0x80000000u;}
void word(Bytes& b,std::uint32_t n){for(unsigned i=0;i<4;++i)b.push_back(static_cast<std::uint8_t>(n>>(8*i)));}
void key_gate(View key){require(key.size()==32&&std::any_of(key.begin(),key.end(),[](auto v){return v!=0;}),"Invalid Companion session key");}
struct SecretBuffer {
    Bytes bytes;
    explicit SecretBuffer(std::size_t n,std::uint8_t v=0):bytes(n,v){}
    ~SecretBuffer(){volatile std::uint8_t* p=bytes.data();for(std::size_t i=0;i<bytes.size();++i)p[i]=0;}
};
Sha256 mac(View key,View frame){
    key_gate(key);require(frame.size()==32||frame.size()==96,"Invalid Companion MAC extent");
    constexpr std::string_view domain="XBETune Companion XBC1 auth v1";
    SecretBuffer inner(64+domain.size()+frame.size(),0x36),outer(96,0x5c);
    for(std::size_t i=0;i<32;++i){inner.bytes[i]^=key[i];outer.bytes[i]^=key[i];}
    std::copy(domain.begin(),domain.end(),inner.bytes.begin()+64);
    std::copy(frame.begin(),frame.end(),inner.bytes.begin()+static_cast<std::ptrdiff_t>(64+domain.size()));
    auto digest=sha256(inner.bytes);std::copy(digest.begin(),digest.end(),outer.bytes.begin()+64);
    volatile std::uint8_t* p=digest.data();for(std::size_t i=0;i<digest.size();++i)p[i]=0;
    return sha256(outer.bytes);
}
bool equal_tag(View a,View b){
    if(a.size()!=32||b.size()!=32)return false;
    unsigned d=0;for(std::size_t i=0;i<32;++i)d|=a[i]^b[i];return d==0;
}
void append_record(CompanionCapture& out,const CompanionFrame& f){
    require(f.telemetry.has_value(),"Expected Companion telemetry");
    if(!out.records.empty()){
        require(ordered(out.records.back().sequence,f.sequence),"Duplicate or backwards Companion record");
        require(out.records.back().title_id==f.telemetry->title_id,"Mixed Companion title IDs");
        require(f.dropped>=out.dropped,"Companion overwrite count decreased");
    }
    out.records.push_back(*f.telemetry);out.dropped=f.dropped;
}
}
CompanionRecord decode_companion_record(View b){
    require(b.size()==record_size&&magic(b,"XBT1")&&u32(b,4)==0x00400001u,"Invalid Companion telemetry header");
    CompanionRecord r{u32(b,8),u32(b,12),u32(b,16),u32(b,20),u32(b,24),u32(b,28),u32(b,32),
        u32(b,36),u32(b,40),u32(b,44),u32(b,48),u32(b,52),u32(b,56),u32(b,60)};
    require(!(r.valid&~31u),"Unknown Companion validity flags");
    if(r.valid&1)require(r.physical_pages&&r.free_pages<=r.physical_pages&&r.minimum_free_pages<=r.free_pages&&
        r.image_pages<=r.physical_pages&&r.pool_pages<=r.physical_pages&&r.stack_pages<=r.physical_pages&&r.cache_pages<=r.physical_pages,"Invalid Companion memory");
    else require(!(r.physical_pages|r.free_pages|r.minimum_free_pages|r.image_pages|r.pool_pages|r.stack_pages|r.cache_pages),"Unavailable Companion memory nonzero");
    require((r.valid&2)||!r.uptime_ms,"Unavailable Companion uptime nonzero");
    require(bool(r.valid&4)==bool(r.frame_us)&&bool(r.valid&8)==bool(r.kernel_build),"Invalid Companion frame/kernel availability");
    return r;
}
CompanionFrame decode_companion_frame(View b){
    require(b.size()>=header_size&&magic(b,"XBC1")&&!u32(b,28),"Invalid Companion frame header");
    auto tag=u32(b,4),n=u32(b,8);
    require(n==b.size()&&((tag==0x00010001u&&n==telemetry_size)||(tag==0x00020001u&&n==header_size&&!u32(b,24))),"Invalid Companion frame type or length");
    CompanionFrame f;f.session=std::uint64_t(u32(b,12))|(std::uint64_t(u32(b,16))<<32);
    require(f.session!=0,"Zero Companion session");f.sequence=u32(b,20);f.dropped=u32(b,24);
    if(n==telemetry_size){f.telemetry=decode_companion_record(b.subspan(header_size));require(f.telemetry->sequence==f.sequence,"Companion sequence mismatch");}
    return f;
}
CompanionCapture decode_companion_snapshot(View b){
    require(b.size()>=112&&b.size()<=1072&&magic(b,"XBH1")&&u32(b,4)==1,"Invalid Companion snapshot header");
    auto n=u32(b,8);require(n&&n<=16&&b.size()==48+64*n,"Invalid Companion snapshot length");
    require(equal_tag(sha256(b.first(b.size()-32)),b.last(32)),"Companion snapshot checksum mismatch");
    CompanionCapture out;out.kind=CompanionCapture::Kind::launcher_snapshot;out.input_hash=sha256(b);out.dropped=u32(b,12);
    for(std::uint32_t i=0;i<n;++i){
        auto r=decode_companion_record(b.subspan(16+64*i,64));
        require(!r.title_id&&(out.records.empty()||ordered(out.records.back().sequence,r.sequence)),"Invalid launcher scope or sequence");
        out.records.push_back(r);
    }
    return out;
}
CompanionCapture decode_companion_capture(View b){
    require(!b.empty()&&b.size()<=frame_limit*telemetry_size,"Invalid Companion capture extent");
    CompanionCapture out;out.kind=CompanionCapture::Kind::raw_frames;out.input_hash=sha256(b);
    std::size_t count=0;
    while(!b.empty()){
        require(++count<=frame_limit&&b.size()>=header_size,"Truncated or oversized Companion capture");
        auto n=u32(b,8);require((n==header_size||n==telemetry_size)&&n<=b.size(),"Truncated Companion frame");
        auto f=decode_companion_frame(b.first(n));b=b.subspan(n);
        require(!out.session||out.session==f.session,"Mixed Companion capture sessions");out.session=f.session;
        if(f.telemetry)append_record(out,f);
        else ++out.acknowledgements;
    }
    require(!out.records.empty(),"No Companion telemetry in capture");return out;
}
CompanionCapture decode_companion_authenticated(View packets,View key,std::uint64_t session,std::uint32_t title){
    key_gate(key);require(session&&!packets.empty()&&packets.size()%packet_size==0&&packets.size()/packet_size<=frame_limit,"Invalid authenticated Companion capture extent");
    CompanionCapture out;out.kind=CompanionCapture::Kind::authenticated_telemetry;out.input_hash=sha256(packets);out.session=session;
    while(!packets.empty()){
        auto p=packets.first(packet_size);packets=packets.subspan(packet_size);
        require(equal_tag(mac(key,p.first(telemetry_size)),p.last(32)),"Companion authentication failed");
        auto f=decode_companion_frame(p.first(telemetry_size));
        require(f.telemetry&&f.session==session&&f.telemetry->title_id==title,"Unexpected Companion session or title");
        append_record(out,f);
    }
    return out;
}
Bytes companion_authenticated_ack(View key,std::uint64_t session,std::uint32_t sequence){
    key_gate(key);require(session!=0,"Zero Companion session");
    Bytes b{'X','B','C','1'};for(auto v:{0x00020001u,32u,static_cast<std::uint32_t>(session),static_cast<std::uint32_t>(session>>32),sequence,0u,0u})word(b,v);
    auto tag=mac(key,b);b.insert(b.end(),tag.begin(),tag.end());return b;
}
std::string companion_capture_json(const CompanionCapture& c){
    std::ostringstream o;auto auth=c.kind==CompanionCapture::Kind::authenticated_telemetry;
    o<<"{\"schema\":\"xbetune-native-companion-import-v1\",\"input_sha256\":\""<<hex(c.input_hash)
     <<"\",\"kind\":\""<<(c.kind==CompanionCapture::Kind::launcher_snapshot?"launcher_snapshot":auth?"authenticated_telemetry":"raw_frames")
     <<"\",\"authenticated\":"<<(auth?"true":"false")<<",\"executable_identity_verified\":false,\"run_freshness_verified\":false,\"phase_verified\":false,\"patch_authorized\":false"
     <<",\"session\":";
    if(c.session)o<<'"'<<std::hex<<std::setw(16)<<std::setfill('0')<<c.session<<std::dec<<'"';else o<<"null";
    o<<",\"local_overwritten_records\":"<<c.dropped<<",\"acknowledgements\":"<<c.acknowledgements<<",\"records\":[";
    bool comma=false;for(auto& r:c.records){
        if(comma)o<<',';
        comma=true;o<<"{\"sequence\":"<<r.sequence<<",\"title_id\":"<<r.title_id<<",\"valid\":"<<r.valid
            <<",\"scope\":\""<<(r.title_id?"title_id_only":"launcher")<<"\",\"uptime_ms\":";
        if(r.valid&2)o<<r.uptime_ms;else o<<"null";
        o<<",\"physical_pages\":";if(r.valid&1)o<<r.physical_pages;else o<<"null";
        o<<",\"free_pages\":";if(r.valid&1)o<<r.free_pages;else o<<"null";
        o<<",\"minimum_free_pages\":";if(r.valid&1)o<<r.minimum_free_pages;else o<<"null";
        for(auto [name,v]:{std::pair{"image_pages",r.image_pages},std::pair{"pool_pages",r.pool_pages},std::pair{"stack_pages",r.stack_pages},std::pair{"cache_pages",r.cache_pages}}){
            o<<",\""<<name<<"\":";if(r.valid&1)o<<v;else o<<"null";
        }
        o<<",\"frame_us\":";if(r.valid&4)o<<r.frame_us;else o<<"null";
        o<<",\"kernel_build\":";if(r.valid&8)o<<r.kernel_build;else o<<"null";
        o<<",\"runtime_reserved_bytes\":"<<r.runtime_bytes<<'}';
    }
    o<<"]}";return o.str();
}
}
