#include "xbt/payload.hpp"
#include "patch_internal.hpp"
#include <algorithm>
#include <array>
#include <set>
#include <limits>
namespace xbt {
namespace {
constexpr std::array<std::string_view,31> names{
    "xbt_load_enabled","xbt_load_timing_hz","xbt_load_enabled_and_memory",
    "xbt_load_standard_debug","xbt_load_standard_debug_stream","xbt_load_standard_debug_overlay",
    "xbt_load_standard_debug_metrics","xbt_load_standard_debug_mode","xbt_native_overlay",
    "xbt_native_overlay_selftest","xbt_native_yuy2","xbt_native_live_tick",
    "xbt_native_metrics_tick","xbt_native_metrics_resolved_tick","xbt_offline_event","xbt_lifetime_record","xbt_lifetime_ledger","xbt_arena_highwater","xbt_device_record",
    "xbt_lifetime_ledger_publish","xbt_arena_highwater_publish","xbt_device_record_publish","xbt_probe_request","xbt_probe_read","xbt_probe_drive","xbt_probe_drive_file","xbt_probe_drive_ini","xbt_probe_drive_run","xbt_metrics_tick_publish","xbt_device_record_retained","xbt_surface_ledger_publish"};
constexpr std::array<std::uint8_t,8> magic{'X','B','T','P',1,0,0,0};
constexpr std::size_t envelope_limit=64u*1024u;
void require(bool v,const char* why){if(!v)throw Error(why);}
bool eq(View a,View b){return a.size()==b.size()&&std::equal(a.begin(),a.end(),b.begin());}
void append(Bytes& b,View v){b.insert(b.end(),v.begin(),v.end());}
void put(Bytes& b,std::uint32_t v){for(unsigned i=0;i<4;++i)b.push_back(static_cast<std::uint8_t>(v>>(8*i)));}
void write(Bytes& b,std::size_t o,std::uint32_t v){for(unsigned i=0;i<4;++i)b.at(o+i)=static_cast<std::uint8_t>(v>>(8*i));}
bool valid_base(std::uint32_t base){return base>=0x10000&&base<0x7fff0000&&base%payload_alignment==0;}
void validate(const Payload& p,std::uint32_t base){
    require(valid_base(base)&&known_payload(p.entry_name)&&!p.code.empty()&&p.code.size()<=payload_max_code&&
        p.entry_offset<p.code.size()&&p.code_hash==sha256(p.code)&&p.absolute_offsets.size()<=p.code.size()/4,
        "Invalid payload identity or extent");
    std::uint64_t end=0;
    for(auto off:p.absolute_offsets){
        require(off>=end&&within(off,4,p.code.size()),"Invalid or overlapping payload relocation");
        auto v=u32(p.code,off);require(v>=base&&std::uint64_t(v)-base<=p.code.size(),"Payload absolute target outside image");
        end=std::uint64_t(off)+4;
    }
}
struct Section32{
    std::uint32_t type{},flags{},va{},offset{},size{},link{},info{},align{},entsize{};
};
View contents(View elf,const Section32& s){return slice(elf,s.offset,s.size);}
std::string_view elf_string(View str,std::uint32_t off){
    require(off<str.size(),"Invalid ELF string offset");
    auto tail=str.subspan(off);auto end=std::find(tail.begin(),tail.end(),0);
    require(end!=tail.end(),"Unterminated ELF symbol");
    return {reinterpret_cast<const char*>(tail.data()),static_cast<std::size_t>(end-tail.begin())};
}
bool contains(const Section32& s,std::uint32_t va,std::uint32_t n){
    return va>=s.va&&within(std::uint64_t(va)-s.va,n,s.size);
}
}
bool known_payload(std::string_view name) noexcept{return std::find(names.begin(),names.end(),name)!=names.end();}
Sha256 payload_source_hash(View source){
    require(source.size()<=2u*1024u*1024u,"Payload source exceeds build budget");
    Bytes normalized;normalized.reserve(source.size());
    for(std::size_t i=0;i<source.size();++i){
        if(source[i]=='\r'&&i+1<source.size()&&source[i+1]=='\n')continue;
        normalized.push_back(source[i]);
    }
    return sha256(normalized);
}
Payload import_payload(View elf,View flat,std::string_view name,const Sha256& source,std::uint32_t base){
    require(known_payload(name)&&valid_base(base)&&elf.size()>=52&&elf.size()<=4u*1024u*1024u&&
        !flat.empty()&&flat.size()<=payload_max_code,"Invalid payload build inputs");
    constexpr std::array<std::uint8_t,7> ident{0x7f,'E','L','F',1,1,1};
    require(eq(elf.first(7),ident)&&u16(elf,16)==2&&u16(elf,18)==3&&u32(elf,20)==1&&
        u16(elf,40)==52&&u16(elf,46)==40,"Expected static little-endian i386 ELF32");
    auto entry=u32(elf,24),table=u32(elf,32);auto count=u16(elf,48);
    require(count&&count<=128&&within(table,std::uint64_t(count)*40,elf.size()),"Invalid ELF section table");
    std::vector<Section32> sections;std::vector<bool> alloc(count,false);
    std::vector<bool> backed(flat.size(),false),used(flat.size(),false);
    bool origin=false,entry_exec=false;
    for(std::uint32_t i=0;i<count;++i){
        auto o=std::size_t(table)+i*40;
        Section32 s{u32(elf,o+4),u32(elf,o+8),u32(elf,o+12),u32(elf,o+16),u32(elf,o+20),
            u32(elf,o+24),u32(elf,o+28),u32(elf,o+32),u32(elf,o+36)};
        sections.push_back(s);
        require(s.type!=4&&s.type!=6&&s.type!=11,"Dynamic or RELA payload unsupported");
        if(!(s.flags&2)||!s.size)continue;
        require(s.type==1&&!(s.flags&1)&&s.va>=base&&within(std::uint64_t(s.va)-base,s.size,flat.size()),
            "Unexpected allocated payload section");
        auto off=s.va-base;require(eq(contents(elf,s),flat.subspan(off,s.size)),"ELF differs from flat image");
        for(std::size_t j=off;j<std::size_t(off)+s.size;++j){require(!backed[j],"Overlapping allocated ELF sections");backed[j]=true;}
        alloc[i]=true;origin=origin||s.va==base;entry_exec=entry_exec||((s.flags&4)&&contains(s,entry,1));
    }
    require(origin&&entry_exec,"Payload origin or executable entry differs");
    for(std::size_t i=0;i<flat.size();++i)require(backed[i]||flat[i]==0,"Nonzero unbacked payload padding");
    unsigned named_entries=0;
    for(auto& s:sections)if(s.type==2){
        require(s.entsize==16&&s.size%16==0&&s.link<sections.size()&&sections[s.link].type==3,"Invalid ELF symbol table");
        auto sym=contents(elf,s),strings=contents(elf,sections[s.link]);
        for(std::size_t i=0;i<sym.size();i+=16){
            if(elf_string(strings,u32(sym,i))!=name)continue;
            auto idx=u16(sym,i+14);
            require(idx<alloc.size()&&alloc[idx]&&(sections[idx].flags&4)&&
                u32(sym,i+4)==entry&&(sym[i+12]&15)==2,"Named entry symbol differs");
            ++named_entries;
        }
    }
    require(named_entries==1,"Missing or ambiguous named entry symbol");
    Payload p{std::string(name),source,sha256(flat),Bytes(flat.begin(),flat.end()),entry-base,{}};
    for(auto& rel:sections)if(rel.type==9){
        require(rel.info<sections.size(),"Invalid relocation section target");
        if(!alloc[rel.info])continue;
        require(rel.entsize==8&&rel.size%8==0&&rel.link<sections.size(),"Invalid relocation section");
        auto& sym=sections[rel.link];require(sym.type==2&&sym.entsize==16&&sym.size%16==0,"Invalid relocation symbol table");
        auto symbols=contents(elf,sym),records=contents(elf,rel);
        for(std::size_t j=0;j<records.size();j+=8){
            auto va=u32(records,j),info=u32(records,j+4),type=info&255,index=info>>8;
            require((type==1||type==2)&&contains(sections[rel.info],va,4)&&within(std::uint64_t(index)*16,16,symbols.size()),
                "Unsupported payload relocation");
            auto off=va-base;auto at=std::size_t(index)*16;auto idx=u16(symbols,at+14);auto value=u32(symbols,at+4);
            require(idx<alloc.size()&&alloc[idx]&&contains(sections[idx],value,0),"External payload relocation");
            for(std::size_t k=off;k<std::size_t(off)+4;++k){require(!used[k],"Overlapping payload relocations");used[k]=true;}
            if(type==1)p.absolute_offsets.push_back(off);
            // Internal PC32 remains unchanged under whole-image relocation.
        }
    }
    std::sort(p.absolute_offsets.begin(),p.absolute_offsets.end());validate(p,base);return p;
}
Bytes encode_payload(const Payload& p){
    validate(p,payload_base);
    Bytes b;append(b,magic);append(b,p.source);append(b,p.code_hash);
    put(b,payload_base);put(b,payload_alignment);put(b,p.entry_offset);
    put(b,static_cast<std::uint32_t>(p.entry_name.size()));put(b,static_cast<std::uint32_t>(p.code.size()));
    put(b,static_cast<std::uint32_t>(p.absolute_offsets.size()));
    append(b,View(reinterpret_cast<const std::uint8_t*>(p.entry_name.data()),p.entry_name.size()));append(b,p.code);
    for(auto off:p.absolute_offsets)put(b,off);
    auto h=sha256(b);append(b,h);return b;
}
Payload decode_payload(View b){
    require(b.size()>=128&&b.size()<=envelope_limit&&eq(b.first(8),magic),"Invalid payload envelope");
    auto body=b.first(b.size()-32);require(eq(sha256(body),b.last(32)),"Payload envelope checksum differs");
    Payload p;std::copy_n(b.begin()+8,32,p.source.begin());std::copy_n(b.begin()+40,32,p.code_hash.begin());
    require(u32(body,72)==payload_base&&u32(body,76)==payload_alignment,"Unsupported payload base or alignment");
    p.entry_offset=u32(body,80);auto n=u32(body,84),size=u32(body,88),count=u32(body,92);
    require(n&&n<=64&&size&&size<=payload_max_code&&count<=size/4&&
        std::uint64_t(96)+n+size+std::uint64_t(count)*4==body.size(),"Invalid payload envelope fields");
    auto name=body.subspan(96,n),code=body.subspan(96+n,size);
    p.entry_name.assign(name.begin(),name.end());p.code.assign(code.begin(),code.end());
    for(std::uint32_t i=0;i<count;++i)p.absolute_offsets.push_back(u32(body,96+n+size+i*4));
    validate(p,payload_base);return p;
}
RelocatedPayload relocate_payload(const Payload& p,std::uint32_t base){
    validate(p,payload_base);require(valid_base(base),"Payload needs 256-byte aligned mapped address");
    RelocatedPayload result{p.code,base+p.entry_offset};
    for(auto off:p.absolute_offsets)write(result.code,off,base+(u32(p.code,off)-payload_base));
    return result;
}
PayloadStage stage_payloads(const Xbe& x,View receipt,std::span<const PayloadRequest> requests,std::stop_token stop){
    require(!stop.stop_requested()&&!requests.empty()&&requests.size()<=64,"Invalid or cancelled payload stage");
    auto r=decode_workspace_receipt(x,receipt);
    std::set<std::string> used;std::vector<Recipe> rows;PayloadStage out;
    for(auto& v:requests){
        require(!stop.stop_requested()&&used.insert(v.component).second&&v.record.size()<=envelope_limit&&
            sha256(v.record)==v.expected_record_hash,"Untrusted, duplicate or cancelled payload request");
        auto pos=std::find_if(r.components.begin(),r.components.end(),[&](auto& c){return c.placement.part.name==v.component;});
        require(pos!=r.components.end()&&pos->placement.part.role==Role::code,"Payload requires reserved code component");
        auto p=decode_payload(v.record);auto code=relocate_payload(p,pos->va);
        require(code.code.size()<=pos->placement.part.bytes,"Payload exceeds reserved component");
        auto original=x.read(pos->va,code.code.size());require(original&&std::all_of(original->begin(),original->end(),[](auto z){return z==0;}),"Payload reservation occupied");
        rows.push_back({v.component,pos->va,Bytes(code.code.size()),std::move(code.code),"payload-stage",{}, {}});
        out.entries.emplace_back(v.component,code.entry);
    }
    out.transaction=detail::apply_transaction(x,x.hash(),rows,true,stop);
    Xbe y(out.transaction.image);
    require(y.entry()==x.entry()&&y.thunk()==x.thunk()&&y.sections().size()==x.sections().size(),"Payload stage changed executable identity");
    for(auto& s:x.sections())if(s.name!=".xbtcod")
        require(eq(slice(x.bytes(),s.raw,s.rawsize),slice(y.bytes(),s.raw,s.rawsize)),"Payload stage changed non-workspace bytes");
    require(eq(restore(y.bytes(),out.transaction),x.bytes()),"Payload stage rollback differs");
    return out;
}
}
