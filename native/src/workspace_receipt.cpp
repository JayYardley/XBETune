#include "xbt/allocator.hpp"
#include <algorithm>
#include <array>
namespace xbt {
namespace {
constexpr std::array<std::uint8_t,8> magic{'X','B','T','W',1,0,0,0};
constexpr std::size_t max_size=96u*1024u;
void append(Bytes& b,View v){b.insert(b.end(),v.begin(),v.end());}
void put(Bytes& b,std::uint32_t n){for(unsigned i=0;i<4;++i)b.push_back(static_cast<std::uint8_t>(n>>(8*i)));}
}
Bytes encode_workspace_receipt(const WorkspaceReceipt& r){
    if(r.header_extent<0x178||r.header_extent>65536||r.original_header.size()!=r.header_extent||
       r.original_size<r.header_extent||r.original_size>256u*1024u*1024u||r.components.size()>64)
        throw Error("Invalid workspace receipt extent");
    std::vector<Component> parts;
    for(auto& c:r.components)parts.push_back(c.placement.part);
    auto cap=std::uint64_t(r.code_bytes)+r.data_bytes;
    if(cap!=32768&&cap!=65536)throw Error("Invalid workspace receipt capacity");
    auto p=plan_workspace(parts,static_cast<std::uint32_t>(cap));
    if(p.code_bytes!=r.code_bytes||p.data_bytes!=r.data_bytes)throw Error("Workspace receipt split differs");
    Bytes b;append(b,magic);append(b,r.source);append(b,r.candidate);
    put(b,static_cast<std::uint32_t>(r.original_size));put(b,static_cast<std::uint32_t>(r.header_extent));
    put(b,p.capacity);put(b,static_cast<std::uint32_t>(parts.size()));append(b,r.original_header);
    for(auto& c:p.components){
        put(b,static_cast<std::uint32_t>(c.part.role));put(b,c.part.bytes);
        put(b,static_cast<std::uint32_t>(c.part.name.size()));
        append(b,View(reinterpret_cast<const std::uint8_t*>(c.part.name.data()),c.part.name.size()));
    }
    auto h=sha256(b);append(b,h);return b;
}
WorkspaceReceipt decode_workspace_receipt(const Xbe& candidate,View b){
    if(b.size()<120||b.size()>max_size||!std::equal(magic.begin(),magic.end(),b.begin()))throw Error("Invalid workspace receipt envelope");
    auto payload=b.first(b.size()-32);auto h=sha256(payload);
    if(!std::equal(h.begin(),h.end(),b.last(32).begin()))throw Error("Workspace receipt checksum differs");
    WorkspaceReceipt saved;std::copy_n(b.begin()+8,32,saved.source.begin());std::copy_n(b.begin()+40,32,saved.candidate.begin());
    saved.original_size=u32(payload,72);saved.header_extent=u32(payload,76);
    auto cap=u32(payload,80),count=u32(payload,84);
    if(saved.header_extent<0x178||saved.header_extent>65536||saved.original_size>256u*1024u*1024u||
       (cap!=32768&&cap!=65536)||count<2||count>64)throw Error("Invalid workspace receipt fields");
    auto header=slice(payload,88,saved.header_extent);saved.original_header.assign(header.begin(),header.end());
    std::size_t pos=88+saved.header_extent;
    std::vector<Component> parts;
    for(std::uint32_t i=0;i<count;++i){
        auto role=u32(payload,pos),bytes=u32(payload,pos+4),length=u32(payload,pos+8);pos+=12;
        if(role>1||!length||length>64)throw Error("Invalid workspace receipt component");
        auto name=slice(payload,pos,length);pos+=length;
        parts.push_back({std::string(name.begin(),name.end()),static_cast<Role>(role),bytes});
    }
    if(pos!=payload.size())throw Error("Trailing workspace receipt bytes");
    auto p=plan_workspace(parts,cap);
    Xbe original(restore_workspace(candidate,saved));
    return qualify_workspace(original,candidate,p);
}
}
