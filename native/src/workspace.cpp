#include "xbt/allocator.hpp"
#include <algorithm>
#include <set>
#include <limits>
namespace xbt {
namespace {
constexpr std::uint32_t page=4096,max_header=65536;
std::uint64_t align(std::uint64_t n,std::uint32_t a){return (n+a-1)&~std::uint64_t(a-1);}
void require(bool ok,const char* message){if(!ok)throw Error(message);}
bool eq(View a,View b){return a.size()==b.size()&&std::equal(a.begin(),a.end(),b.begin());}
bool zero(View b){return std::all_of(b.begin(),b.end(),[](auto v){return v==0;});}
bool role_ok(Role r){return r==Role::code||r==Role::data;}
std::uint32_t flags(Role r){return r==Role::code?6u:3u;}
const char* name(Role r){return r==Role::code?".xbtcod":".xbtdat";}
bool workspace_name(const Section& s){return s.name==".xbtcod"||s.name==".xbtdat";}
void write32(Bytes& b,std::size_t o,std::uint32_t v){
    for(unsigned i=0;i<4;++i)b.at(o+i)=static_cast<std::uint8_t>(v>>(8*i));
}
std::size_t first_raw(const Xbe& x){
    std::size_t first=x.bytes().size();
    require(x.base()==0x10000&&(x.build_type()=="retail"||x.build_type()=="debug")&&x.imports_resolved()&&
        x.headers()<=max_header&&x.bytes().size()<=256u*1024u*1024u,"Unsupported allocator image");
    for(auto& s:x.sections()){
        require(s.rawsize<=s.vsize&&std::uint64_t(s.va)+s.vsize<=0x80000000ull,"Unsupported section extent");
        if(s.rawsize)first=std::min(first,std::size_t(s.raw));
    }
    require(first>=x.headers()&&first<=max_header&&first<x.bytes().size(),"Unsupported header extent");
    return first;
}
View region(const Xbe& x,std::size_t field,std::size_t n){
    if(!n)return {};
    auto ptr=u32(x.bytes(),field);
    require(ptr>=x.base()&&within(std::uint64_t(ptr)-x.base(),n,x.headers()),"Relocated metadata outside headers");
    return slice(x.bytes(),ptr-x.base(),n);
}
View certificate(const Xbe& x){
    auto n=u32(region(x,0x118,4),0);
    require(n>=0x1d0&&n<=0x1ec,"Unsupported certificate size");
    return region(x,0x118,n);
}
View string_region(const Xbe& x,std::size_t field,std::size_t step){
    auto ptr=u32(x.bytes(),field);
    if(!ptr)return {};
    require(ptr>=x.base()&&std::uint64_t(ptr)-x.base()<x.headers(),"Debug or section name outside headers");
    auto b=x.bytes().subspan(ptr-x.base(),x.headers()-(ptr-x.base()));
    for(std::size_t i=0;i+step<=b.size();i+=step)
        if(zero(b.subspan(i,step)))return b.first(i+step);
    throw Error("Unterminated header string");
}
std::uint64_t image_end(const Xbe& x){
    std::uint64_t e=std::uint64_t(x.base())+x.headers();
    for(auto& s:x.sections())e=std::max(e,std::uint64_t(s.va)+s.vsize);
    return e;
}
void stopped(std::stop_token s){if(s.stop_requested())throw Error("Workspace cancelled");}
void compare_common(const Xbe& a,const Xbe& b,std::size_t added,std::stop_token stop,bool raw_helper){
    stopped(stop);
    auto first=first_raw(a);
    require(first_raw(b)==first&&b.sections().size()==a.sections().size()+added&&
        b.bytes().size()>a.bytes().size()&&eq(a.bytes().subspan(first),b.bytes().subspan(first,a.bytes().size()-first)),
        "Allocator changed original file body or mapping");
    require(a.entry()==b.entry()&&a.thunk()==b.thunk()&&a.build_type()==b.build_type()&&a.imports().size()==b.imports().size(),
        "Allocator changed executable identity");
    for(std::size_t i=0;i<a.imports().size();++i)
        require(a.imports()[i].slot==b.imports()[i].slot&&a.imports()[i].ordinal==b.imports()[i].ordinal,"Allocator changed imports");
    auto h=u32(a.bytes(),0x110);
    require((h==0x178||h==0x180||h==0x184)&&u32(b.bytes(),0x110)==h&&h<=a.headers()&&h<=b.headers(),"Unsupported fixed header");
    require(eq(a.bytes().first(0x104),b.bytes().first(0x104)),"Allocator changed original signature bytes");
    const std::set<std::size_t> reloc{0x108,0x10c,0x118,0x11c,0x120,0x14c,0x150,0x154,0x164,0x168,0x16c,0x170};
    for(std::size_t i=0x104;i<h;i+=4){
        if(reloc.contains(i)||(i==0x178&&h>=0x180))continue;
        if(i==0x180&&h>=0x184&&raw_helper&&u32(b.bytes(),i)==0){
            auto va=u32(a.bytes(),i);
            if(va)require(a.section(va)&&a.offset(va)&&b.offset(va)==a.offset(va),"Cannot restore CodeView pointer");
            continue;
        }
        require(u32(a.bytes(),i)==u32(b.bytes(),i),"Unexpected fixed-header mutation");
    }
    require(u32(a.bytes(),0x15c)==0,"Non-kernel import metadata unsupported");
    require(eq(certificate(a),certificate(b)),"Certificate bytes changed");
    auto n=u32(a.bytes(),0x160);require(n<=64,"Library count exceeds limit");
    require(eq(region(a,0x164,n*16),region(b,0x164,n*16)),"Library metadata changed");
    for(auto field:{0x168u,0x16cu}){
        auto ptr=u32(a.bytes(),field);
        require(ptr?eq(region(a,field,16),region(b,field,16)):u32(b.bytes(),field)==0,"Dedicated library metadata changed");
    }
    if(h>=0x180){
        auto count=u32(a.bytes(),0x17c);require(count<=64,"Feature library count exceeds limit");
        require(eq(region(a,0x178,count*16),region(b,0x178,count*16)),"Feature library metadata changed");
    }
    for(auto field:{0x14cu,0x150u,0x154u})
        require(eq(string_region(a,field,field==0x154?2:1),string_region(b,field,field==0x154?2:1)),"Debug filename changed");
    require(eq(region(a,0x170,u32(a.bytes(),0x174)),region(b,0x170,u32(b.bytes(),0x174))),"Logo changed");
    auto pe=u32(a.bytes(),0x13c);
    if(pe>=a.base()&&std::uint64_t(pe)-a.base()+2<=first){
        auto o=std::size_t(pe-a.base());
        if(a.bytes()[o]=='M'&&a.bytes()[o+1]=='Z')require(eq(slice(a.bytes(),o,first-o),slice(b.bytes(),o,first-o)),"Embedded PE header changed");
    }
    for(std::size_t i=0;i<a.sections().size();++i){
        stopped(stop);
        auto& s=a.sections()[i];auto& t=b.sections()[i];
        require(s.name==t.name&&s.flags==t.flags&&s.va==t.va&&s.vsize==t.vsize&&s.raw==t.raw&&s.rawsize==t.rawsize,"Original section changed");
        require(eq(string_region(a,s.header+20,1),string_region(b,t.header+20,1))&&
            eq(slice(a.bytes(),s.header+24,4),slice(b.bytes(),t.header+24,4))&&
            eq(slice(a.bytes(),s.header+36,20),slice(b.bytes(),t.header+36,20)),"Original section metadata changed");
    }
    for(std::size_t i=1;i<b.sections().size();++i){
        auto& s=b.sections()[i-1];auto& t=b.sections()[i];
        if((std::uint64_t(s.va)+s.vsize-1)/page==t.va/page)
            require(u32(b.bytes(),s.header+32)==u32(b.bytes(),t.header+28),"Shared page reference differs");
    }
}
void appended(const Xbe& x,const Section& s,Role role,std::uint32_t bytes,
              std::uint64_t raw,std::uint64_t min_va,bool helper){
    require(role_ok(role)&&bytes>=page&&bytes%page==0&&s.name==name(role)&&
        s.flags==(helper?7u:flags(role))&&s.rawsize==bytes&&s.vsize==bytes&&s.raw==raw&&
        s.va%page==0&&s.raw%page==0&&s.va>=align(min_va,page)&&
        eq(string_region(x,s.header+20,1),View(reinterpret_cast<const std::uint8_t*>(name(role)),8))&&
        zero(slice(x.bytes(),s.raw,s.rawsize)),"Appended workspace section differs");
    if(!helper){
        auto d=section_digest(slice(x.bytes(),s.raw,s.rawsize));
        require(eq(d,slice(x.bytes(),s.header+36,20)),"Workspace section digest differs");
    }
}
}
void preflight_allocator(const Xbe& x,Role role,std::uint32_t bytes){
    require(role_ok(role)&&bytes>=page&&bytes<=65536&&bytes%page==0,"Invalid allocator request");
    auto first=first_raw(x);
    require(x.bytes().size()%page==0&&x.sections().size()<1024&&
        x.sections().front().va-x.base()==first&&
        align(std::uint64_t(x.sections().back().raw)+x.sections().back().rawsize,page)==x.bytes().size()&&
        std::uint64_t(x.sections().back().va)+x.sections().back().vsize==image_end(x),"Unsupported allocator append layout");
    require(std::none_of(x.sections().begin(),x.sections().end(),[&](auto& s){return s.name==name(role);}),"Workspace role already present");
    auto h=u32(x.bytes(),0x110);
    require((h==0x178||h==0x180||h==0x184)&&h<=x.headers(),"Unsupported fixed header");
    (void)certificate(x);
    auto n=u32(x.bytes(),0x160);require(n&&n<=64&&u32(x.bytes(),0x15c)==0,"Unsupported library or import metadata");
    (void)region(x,0x164,n*16);
    for(auto field:{0x168u,0x16cu})if(u32(x.bytes(),field))(void)region(x,field,16);
    if(h>=0x180){
        auto count=u32(x.bytes(),0x17c);require(count<=64,"Invalid feature metadata");
        (void)region(x,0x178,count*16);
    }
    for(auto field:{0x14cu,0x150u,0x154u}){
        require(u32(x.bytes(),field)!=0,"Missing debug filename pointer");
        (void)string_region(x,field,field==0x154?2:1);
    }
    for(auto& s:x.sections()){
        auto raw=string_region(x,s.header+20,1);
        require(!raw.empty()&&raw.size()<=64,"Invalid section name");
    }
    auto logo=u32(x.bytes(),0x170),length=u32(x.bytes(),0x174);
    require(logo>=x.base()&&within(logo-x.base(),length,x.headers()),"Invalid logo metadata");
    auto end=std::uint64_t(logo)-x.base()+length;
    auto required=align(56+7+16,4);
    require(within(end,required,first),"Insufficient allocator header capacity");
    auto pe=u32(x.bytes(),0x13c);
    if(pe){
        require(pe>=x.base()&&within(pe-x.base(),2,x.bytes().size()),"Invalid PE pointer");
        auto o=pe-x.base();
        if(x.bytes()[o]=='M'&&x.bytes()[o+1]=='Z')
            require(o<=first&&within(end,required,o),"Expansion would discard embedded PE headers");
    }
}
WorkspacePlan plan_workspace(std::span<const Component> parts,std::uint32_t capacity){
    require((capacity==32768||capacity==65536)&&parts.size()>=2&&parts.size()<=64,"Invalid workspace capacity or component count");
    WorkspacePlan p;p.capacity=capacity;std::set<std::string> names;
    std::uint64_t code=0,data=0;
    for(auto& v:parts){
        require(role_ok(v.role)&&!v.name.empty()&&v.name.size()<=64&&v.bytes&&v.bytes<=capacity&&
            std::all_of(v.name.begin(),v.name.end(),[](unsigned char c){return (c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='_'||c=='-'||c=='.';})&&
            names.insert(v.name).second,"Invalid or duplicate workspace component");
        auto& used=v.role==Role::code?code:data;
        used=align(used,16);require(within(used,v.bytes,capacity),"Workspace component exceeds capacity");
        p.components.push_back({v,static_cast<std::uint32_t>(used)});used+=v.bytes;
    }
    require(code&&data&&align(code,page)+align(data,page)<=capacity,"Workspace exceeds capacity after alignment");
    p.code_bytes=static_cast<std::uint32_t>(align(code,page));p.data_bytes=capacity-p.code_bytes;return p;
}
Bytes normalize_allocator_output(const Xbe& before,const Xbe& raw,Role role,std::uint32_t bytes,std::stop_token stop){
    require(role_ok(role)&&bytes>=page&&bytes<=65536&&bytes%page==0&&
        before.bytes().size()%page==0&&raw.bytes().size()==before.bytes().size()+bytes,"Invalid helper append size");
    require(std::none_of(before.sections().begin(),before.sections().end(),[&](auto& s){return s.name==name(role);}),"Workspace role already present");
    compare_common(before,raw,1,stop,true);
    auto& s=raw.sections().back();appended(raw,s,role,bytes,before.bytes().size(),image_end(before),true);
    Bytes normalized(raw.bytes().begin(),raw.bytes().end());
    write32(normalized,s.header,flags(role));
    auto digest=section_digest(slice(raw.bytes(),s.raw,s.rawsize));
    std::copy(digest.begin(),digest.end(),normalized.begin()+static_cast<std::ptrdiff_t>(s.header+36));
    if(u32(before.bytes(),0x110)>=0x184)write32(normalized,0x180,u32(before.bytes(),0x180));
    auto extent=std::max<std::uint64_t>(before.image_size(),align(std::uint64_t(s.va)+s.vsize-before.base(),page));
    require(extent<=UINT32_MAX,"Workspace image extent overflow");write32(normalized,0x10c,static_cast<std::uint32_t>(extent));
    Xbe checked(normalized);compare_common(before,checked,1,stop,false);
    appended(checked,checked.sections().back(),role,bytes,before.bytes().size(),image_end(before),false);
    return normalized;
}
WorkspaceReceipt qualify_workspace(const Xbe& a,const Xbe& b,const WorkspacePlan& p,std::stop_token stop){
    // Caller-provided plan is not authoritative; reconstruct offsets.
    std::vector<Component> parts;require(p.components.size()<=64,"Workspace plan exceeds limit");
    for(auto& c:p.components)parts.push_back(c.part);
    auto canonical=plan_workspace(parts,p.capacity);
    require(canonical.code_bytes==p.code_bytes&&canonical.data_bytes==p.data_bytes,"Workspace plan capacity differs");
    for(std::size_t i=0;i<p.components.size();++i)require(canonical.components[i].offset==p.components[i].offset,"Workspace component offset differs");
    require(std::none_of(a.sections().begin(),a.sections().end(),workspace_name)&&
        a.bytes().size()%page==0&&b.bytes().size()==a.bytes().size()+p.capacity,"Invalid workspace source or length");
    compare_common(a,b,2,stop,false);
    auto& c=b.sections()[b.sections().size()-2];auto& d=b.sections().back();
    appended(b,c,Role::code,p.code_bytes,a.bytes().size(),image_end(a),false);
    appended(b,d,Role::data,p.data_bytes,std::uint64_t(c.raw)+c.rawsize,std::uint64_t(c.va)+c.vsize,false);
    require(b.image_size()==std::max<std::uint64_t>(a.image_size(),align(std::uint64_t(d.va)+d.vsize-a.base(),page)),"Workspace image extent differs");
    WorkspaceReceipt r;r.source=a.hash();r.candidate=b.hash();r.original_size=a.bytes().size();r.header_extent=first_raw(a);
    r.original_header.assign(a.bytes().begin(),a.bytes().begin()+static_cast<std::ptrdiff_t>(r.header_extent));
    r.code_va=c.va;r.data_va=d.va;r.code_bytes=c.rawsize;r.data_bytes=d.rawsize;
    for(auto& v:canonical.components){
        stopped(stop);auto& s=v.part.role==Role::code?c:d;
        require(within(v.offset,v.part.bytes,s.rawsize)&&b.offset(s.va+v.offset,v.part.bytes)==s.raw+v.offset,"Workspace placement differs");
        r.components.push_back({v,s.va+v.offset,s.raw+v.offset});
    }
    require(eq(restore_workspace(b,r),a.bytes()),"Workspace rollback differs");
    return r;
}
Bytes restore_workspace(const Xbe& b,const WorkspaceReceipt& r){
    require(b.hash()==r.candidate&&r.header_extent>=0x178&&r.header_extent<=max_header&&
        r.header_extent<=r.original_size&&r.original_header.size()==r.header_extent&&
        r.original_size<b.bytes().size()&&(b.bytes().size()-r.original_size==32768||b.bytes().size()-r.original_size==65536),
        "Workspace rollback identity or extent differs");
    Bytes original=r.original_header;auto tail=slice(b.bytes(),r.header_extent,r.original_size-r.header_extent);
    original.insert(original.end(),tail.begin(),tail.end());
    require(sha256(original)==r.source,"Workspace restored source differs");return original;
}
}
