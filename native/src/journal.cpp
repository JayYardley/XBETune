#include "xbt/patch.hpp"
#include <algorithm>
#include <array>
namespace xbt {
namespace {
constexpr std::array<std::uint8_t,8> magic{'X','B','T','J',1,0,0,0};
constexpr std::size_t max_payload=16u*1024u*1024u+1024u*20u;
constexpr std::size_t max_journal=2*max_payload+(max_recipes+1024)*8+108;
void append(Bytes& b,View v){b.insert(b.end(),v.begin(),v.end());}
void put(Bytes& b,std::uint32_t n){for(unsigned i=0;i<4;++i)b.push_back(static_cast<std::uint8_t>(n>>(8*i)));}
void validate(const Transaction& tx){
    if(tx.journal.empty()||tx.journal.size()>max_recipes+1024)throw Error("Invalid journal count");
    std::size_t total=0;std::vector<std::pair<std::size_t,std::size_t>> spans;
    for(auto& c:tx.journal){
        if(c.before.empty()||c.before.size()!=c.after.size()||c.before==c.after||
           !within(c.offset,c.before.size(),max_file)||!within(total,c.before.size(),max_payload))
            throw Error("Invalid journal span");
        total+=c.before.size();spans.emplace_back(c.offset,c.offset+c.before.size());
    }
    std::sort(spans.begin(),spans.end());
    for(std::size_t i=1;i<spans.size();++i)if(spans[i].first<spans[i-1].second)throw Error("Overlapping journal spans");
}
}
Bytes encode_journal(const Transaction& tx){
    validate(tx);
    Bytes b;append(b,magic);append(b,tx.source);append(b,tx.candidate);put(b,static_cast<std::uint32_t>(tx.journal.size()));
    // Canonical file-offset order regardless of transaction construction.
    std::vector<const Change*> order;for(auto& c:tx.journal)order.push_back(&c);
    std::sort(order.begin(),order.end(),[](auto a,auto c){return a->offset<c->offset;});
    for(auto c:order){
        put(b,static_cast<std::uint32_t>(c->offset));put(b,static_cast<std::uint32_t>(c->before.size()));
        append(b,c->before);append(b,c->after);
    }
    auto checksum=sha256(b);append(b,checksum);return b;
}
Transaction decode_journal(View b){
    if(b.size()<108||b.size()>max_journal||!std::equal(magic.begin(),magic.end(),b.begin()))
        throw Error("Invalid native journal envelope");
    auto payload=b.first(b.size()-32);auto check=sha256(payload);
    if(!std::equal(check.begin(),check.end(),b.last(32).begin()))throw Error("Native journal checksum differs");
    Transaction tx;std::copy_n(b.begin()+8,32,tx.source.begin());std::copy_n(b.begin()+40,32,tx.candidate.begin());
    auto n=u32(payload,72);
    if(!n||n>max_recipes+1024)throw Error("Invalid native journal count");
    std::size_t pos=76,total=0,end=0;
    for(std::uint32_t i=0;i<n;++i){
        auto off=u32(payload,pos),len=u32(payload,pos+4);pos+=8;
        if(!len||off<end||!within(off,len,max_file)||!within(total,len,max_payload))
            throw Error("Invalid native journal span");
        auto before=slice(payload,pos,len);pos+=len;auto after=slice(payload,pos,len);pos+=len;
        total+=len;end=std::size_t(off)+len;
        tx.journal.push_back({off,Bytes(before.begin(),before.end()),Bytes(after.begin(),after.end())});
    }
    if(pos!=payload.size())throw Error("Trailing native journal bytes");
    validate(tx);return tx;
}
}
