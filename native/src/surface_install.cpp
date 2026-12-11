#include "xbt/surface_install.hpp"
#include "patch_internal.hpp"
#include <algorithm>
#include <map>
#include <set>
namespace xbt {
namespace {
constexpr std::uint32_t wrapper_bytes=192,max_hooks=32,mailbox_bytes=1044;
void require(bool b,const char* s){if(!b)throw Error(s);}
void check(std::stop_token stop){require(!stop.stop_requested(),"Surface installer cancelled");}
bool eq(View a,View b){return a.size()==b.size()&&std::equal(a.begin(),a.end(),b.begin());}
bool nz(View a){return std::any_of(a.begin(),a.end(),[](auto v){return v!=0;});}
void word(Bytes& b,std::uint32_t n){for(unsigned i=0;i<4;++i)b.push_back(static_cast<std::uint8_t>(n>>(i*8)));}
void string_field(Bytes& b,const std::string& v,std::size_t cap){
    require(v.size()<=cap,"Surface symbol field exceeds bound");word(b,static_cast<std::uint32_t>(v.size()));b.insert(b.end(),v.begin(),v.end());
}
std::string_view name(const SymbolMatch& s){
    auto n=std::string_view(s.name);auto i=n.rfind('_');
    if(i!=n.npos&&n.size()-i==5&&std::all_of(n.begin()+static_cast<std::ptrdiff_t>(i+1),n.end(),[](char v){return v>='0'&&v<='9';}))n=n.substr(0,i);
    return n;
}
std::optional<SurfaceHookKind> classify(const SymbolMatch& s){
    if(s.library!="D3D8")return {};
    auto n=name(s);
    if(n=="D3DDevice_CreateImageSurface")return SurfaceHookKind::create;
    if(n=="D3DDevice_CreateTexture")return SurfaceHookKind::texture;
    if(n=="D3DResource_Release")return SurfaceHookKind::release;
    if(n=="D3DDevice_Reset"||n=="D3DDevice_Release")return SurfaceHookKind::boundary;
    if(n=="Direct3D_CreateDevice"||n=="Direct3D_CreateDevice_16"||n=="Direct3D_CreateDevice_4")return SurfaceHookKind::initial_device;
    return {};
}
bool related(const SymbolMatch& s){
    auto n=name(s);
    return n.find("CreateImageSurface")!=n.npos||n.find("CreateTexture")!=n.npos||n.find("CreateCubeTexture")!=n.npos||n.find("CreateVolumeTexture")!=n.npos||n.find("Resource_Release")!=n.npos||
        n.find("CreateDevice")!=n.npos||n.find("Device_Reset")!=n.npos||n.find("Device_Release")!=n.npos;
}
void analysis_gate(const Analysis& a){
    require(!a.cancelled&&!a.ambiguous&&!a.budget_exhausted,"Surface analysis incomplete");
    for(auto& i:a.issues)require(i.kind==IssueKind::unresolved_transfer,"Surface decode issue");
}
void direct(const Xbe& x,const Analysis& a,std::uint32_t va,std::uint32_t target){
    auto i=a.instruction(va);auto sec=x.section(va);auto b=x.read(va,5);
    require(i&&i->size==5&&i->flow==Flow::call&&i->target==target&&b&&(*b)[0]==0xe8&&
        sec&&sec->executable()&&sec->preloaded()&&a.instruction(target)&&va!=x.entry()&&va!=target,"Invalid surface call site");
    for(unsigned j=0;j<5;++j)require(a.incoming(va+j).empty(),"Alternate reference into surface hook");
}
Payload trusted(const SurfaceRecordRequest& r){
    require(r.abi_reviewed&&r.integer_context_reviewed&&r.ownership_reviewed&&r.output_read_reviewed&&r.lifecycle_reviewed&&r.tick_reviewed&&
        nz(r.symbols.source)&&nz(r.symbols.helper)&&r.symbols.symbols.size()<=65536&&r.sites.size()>=3&&r.sites.size()<=max_hooks&&
        r.payload_record.size()<=65536&&sha256(r.payload_record)==r.payload_hash,"Reviewed surface recorder required");
    auto p=decode_payload(r.payload_record);require(p.entry_name=="xbt_surface_ledger_publish","Wrong surface payload");
    return p;
}
void transfer(Bytes& b,std::uint32_t va,std::uint32_t target,std::uint8_t opcode=0xe8){
    auto d=std::int64_t(target)-static_cast<std::int64_t>(std::uint64_t(va)+b.size()+5);
    require(d>=INT32_MIN&&d<=INT32_MAX,"Surface transfer outside rel32");b.push_back(opcode);word(b,static_cast<std::uint32_t>(d));
}
const LocatedComponent& component(const Xbe& x,const WorkspaceReceipt& r,const char* name,Role role,std::size_t n){
    auto i=std::find_if(r.components.begin(),r.components.end(),[&](auto& v){return v.placement.part.name==name;});
    require(i!=r.components.end()&&i->placement.part.role==role&&i->placement.part.bytes>=n&&i->va%4==0,"Surface component absent");
    auto b=x.read(i->va,n);require(b&&!nz(*b),"Surface component not empty");return *i;
}
SurfaceHook wrapper(SurfaceHookSite s,std::uint32_t va,std::uint32_t entry,std::uint32_t state,std::uint32_t mailbox){
    SurfaceHook h{s,va,{},{}};auto& b=h.code;
    auto emit=[&](std::initializer_list<std::uint8_t> v){b.insert(b.end(),v);};
    auto push=[&](std::uint32_t v){b.push_back(0x68);word(b,v);};
    auto save=[&]{emit({0x9c,0x60,0xfc});};auto restore_context=[&]{emit({0x61,0x9d});};
    // Recorder cdecl: state,event,site,object,bytes,result,mailbox,words.
    // Save integer registers and flags including DF, call freestanding
    // integer-only payload, then restore original context.
    auto event=[&](std::uint32_t kind,bool object_edx,bool result_eax,std::uint32_t bytes){
        push(261);push(mailbox);if(result_eax)emit({0x50});else push(0);
        push(bytes);if(object_edx)emit({0x52});else push(0);
        push(kind?s.call_va:0);push(kind);push(state);
        transfer(b,va,entry);emit({0x83,0xc4,0x20});
    };
    auto kind=s.kind;save();
    if(kind==SurfaceHookKind::create||kind==SurfaceHookKind::texture||kind==SurfaceHookKind::release){
        const bool create=kind!=SurfaceHookKind::release;
        if(!create)emit({0x8b,0x54,0x24,0x28}); // first original arg after 36-byte save
        event(create?1u:3u,!create,false,create?s.nominal_bytes:0u);restore_context();
        unsigned argc=kind==SurfaceHookKind::texture?7u:create?4u:1u;
        for(unsigned i=0;i<argc;++i)emit({0xff,0x74,0x24,static_cast<std::uint8_t>(argc*4)});
        transfer(b,va,s.target);save();
        if(create){
            // On failure do not read even the reviewed output slot.
            // EAX remains the original HRESULT. A success with null
            // output is rejected by the recorder. No object dereference.
            emit({0x31,0xd2,0x85,0xc0,0x78,0x06,0x8b,0x15});word(b,s.slot);
        }else emit({0x8b,0x54,0x24,0x28});
        event(create?2u:4u,true,true,0);restore_context();
        emit({0xc2,static_cast<std::uint8_t>(argc*4),0});
    }else{
        event(static_cast<std::uint32_t>(kind),false,false,0);restore_context();
        transfer(b,va,s.target,0xe9); // no assumptions about original boundary/tick arguments
    }
    require(b.size()<=wrapper_bytes,"Surface wrapper exceeds reservation");transfer(h.redirect,s.call_va,va);return h;
}
}
std::vector<SurfaceHookSite> discover_surface_hooks(const Xbe& x,const SymbolScan& scan,std::uint32_t tick,std::uint32_t tick_target,
        const Limits& limits,std::stop_token stop){
    check(stop);require(scan.source==x.hash()&&nz(scan.helper)&&scan.symbols.size()<=65536,"Surface scan identity differs");
    auto research=discover_graphics(x,scan,limits,stop);
    require(!research.incomplete&&!research.cancelled&&!research.truncated&&!research.origins.empty(),"Incomplete conventional surface discovery");
    auto a=analyze(x,limits,stop);analysis_gate(a);
    std::map<std::uint32_t,std::optional<SurfaceHookKind>> targets;
    for(auto& s:scan.symbols){
        check(stop);auto k=classify(s);
        require(!related(s)||k.has_value(),"Unsupported named surface lifecycle ABI");
        auto [i,added]=targets.emplace(s.va,k);
        require(added||i->second==k,"Conflicting symbol at surface target");
    }
    std::map<std::uint32_t,SurfaceHookSite> sites;
    auto add=[&](SurfaceHookSite s){
        direct(x,a,s.call_va,s.target);
        require(sites.size()<max_hooks&&sites.emplace(s.call_va,s).second,"Duplicate or excessive surface sites");
    };
    for(auto& o:research.origins){
        require(!o.ambiguous_slot&&!o.other_decoded_references&&!o.releases.empty(),"Unresolved surface slot ownership");
        require(!o.nominal_bytes||*o.nominal_bytes<=128u*1024u*1024u,"Surface nominal extent exceeds bound");
        add({o.texture?SurfaceHookKind::texture:SurfaceHookKind::create,o.call_va,o.target,o.output_slot,o.width,o.height,o.format,
            static_cast<std::uint32_t>(o.nominal_bytes.value_or(0)),o.levels,o.usage,o.pool});
        for(auto va:o.releases){
            auto i=a.instruction(va);require(i&&i->target,"Surface release target unavailable");
            add({SurfaceHookKind::release,va,*i->target,o.output_slot});
        }
    }
    // Inventory every decoded call to a named lifecycle target.
    // Reject non-call aliases, unmatched releases and creation paths.
    for(auto& [target,k]:targets)if(k){
        require(a.instruction(target),"Surface lifecycle target not decoded");
        for(auto ref:a.incoming(target)){
            check(stop);
            auto i=a.instruction(ref.from);
            require(ref.kind==RefKind::call&&i&&i->flow==Flow::call&&i->target==target,"Nonconventional lifecycle reference");
            if(*k==SurfaceHookKind::boundary||*k==SurfaceHookKind::initial_device)add({*k,ref.from,target});
            else{
                auto s=sites.find(ref.from);
                require(s!=sites.end()&&s->second.kind==*k&&s->second.target==target,"Unmatched surface creation or release");
            }
        }
    }
    require(!targets.contains(tick_target)||!targets.at(tick_target),"Tick cannot be a surface lifecycle target");
    add({SurfaceHookKind::tick,tick,tick_target});
    std::vector<SurfaceHookSite> result;for(auto& [va,s]:sites){(void)va;result.push_back(s);}
    return result;
}
Sha256 surface_request_identity(const SurfaceRecordRequest& r){
    (void)trusted(r);Bytes b{'X','B','T','S','U','R','F',1};
    for(auto& hash:{r.symbols.source,r.symbols.helper,r.payload_hash})b.insert(b.end(),hash.begin(),hash.end());
    word(b,static_cast<std::uint32_t>(r.symbols.symbols.size()));
    for(auto& s:r.symbols.symbols){
        word(b,s.va);word(b,s.build);string_field(b,s.library,32);string_field(b,s.name,512);
        require(b.size()<=8u*1024u*1024u,"Surface symbol inventory exceeds bound");
    }
    word(b,static_cast<std::uint32_t>(r.sites.size()));
    for(auto& s:r.sites)for(auto v:{static_cast<std::uint32_t>(s.kind),s.call_va,s.target,s.slot,s.width,s.height,s.format,s.nominal_bytes})word(b,v);
    for(auto& s:r.sites)if(s.kind==SurfaceHookKind::texture){
        for(auto v:{s.call_va,s.levels,s.usage,s.pool})word(b,v);
    }
    return sha256(b);
}
std::vector<Component> surface_record_components(const SurfaceRecordRequest& r){
    auto p=trusted(r);return {{"surface-payload",Role::code,static_cast<std::uint32_t>(p.code.size())},
        {"surface-wrappers",Role::code,static_cast<std::uint32_t>(r.sites.size())*wrapper_bytes},
        {"surface-state",Role::data,surface_ledger_bytes},{"surface-mailbox",Role::data,mailbox_bytes}};
}
SurfaceRecordInstall install_surface_recorder(const Xbe& x,View receipt,const SurfaceRecordRequest& req,
        const Limits& limits,std::stop_token stop){
    check(stop);auto p=trusted(req);auto r=decode_workspace_receipt(x,receipt);Xbe original(restore_workspace(x,r));
    require(original.hash()==req.symbols.source&&original.bytes().size()<=32u*1024u*1024u,"Surface source differs");
    auto tick=std::find_if(req.sites.begin(),req.sites.end(),[](auto& v){return v.kind==SurfaceHookKind::tick;});
    require(tick!=req.sites.end()&&discover_surface_hooks(original,req.symbols,tick->call_va,tick->target,limits,stop)==req.sites,
        "Independent surface call inventory differs");
    auto& payload=component(x,r,"surface-payload",Role::code,p.code.size());
    auto& wrappers=component(x,r,"surface-wrappers",Role::code,req.sites.size()*wrapper_bytes);
    auto& state=component(x,r,"surface-state",Role::data,surface_ledger_bytes);
    auto& mailbox=component(x,r,"surface-mailbox",Role::data,mailbox_bytes);
    auto relocated=relocate_payload(p,payload.va);
    std::set<std::uint32_t> sites;for(auto& s:req.sites)sites.insert(s.call_va);
    auto raw=original.bytes();auto fixed=u32(raw,0x110);
    require(fixed==0x178||fixed==0x180||fixed==0x184,"Unsupported surface literal scan header");
    for(std::size_t i=0;i+4<=raw.size();++i){
        if((i&0xffff)==0)check(stop);
        if(i>=0x104&&i+4<=fixed&&i%4)continue;
        auto v=u32(raw,i);
        require(!(v>=r.code_va&&std::uint64_t(v)-r.code_va<r.code_bytes)&&
                !(v>=r.data_va&&std::uint64_t(v)-r.data_va<r.data_bytes),("Original literal aliases surface workspace at file offset "+std::to_string(i)).c_str());
        auto it=sites.upper_bound(v);require(it==sites.begin()||std::uint64_t(v)-*std::prev(it)>=5,"Original literal aliases surface hook");
    }
    std::vector<Recipe> rows{{"surface-payload",payload.va,Bytes(relocated.code.size()),std::move(relocated.code),"surface",{},{}}};
    SurfaceRecordInstall out;out.original=original.hash();out.state_va=state.va;out.mailbox_va=mailbox.va;out.payload_entry=relocated.entry;
    auto va=wrappers.va;
    for(auto& s:req.sites){
        check(stop);auto h=wrapper(s,va,relocated.entry,state.va,mailbox.va);
        auto before=x.read(s.call_va,5),old=original.read(s.call_va,5);
        require(before&&old&&eq(*before,*old),"Original surface call differs");
        auto id=std::to_string(s.call_va);
        rows.push_back({"surface-wrapper-"+id,va,Bytes(h.code.size()),h.code,"surface",{"surface-payload"},{}});
        rows.push_back({"surface-call-"+id,s.call_va,Bytes(before->begin(),before->end()),h.redirect,"surface",{"surface-wrapper-"+id},{}});
        out.hooks.push_back(std::move(h));va+=wrapper_bytes;
    }
    auto tx=detail::apply_transaction(x,x.hash(),rows,true,stop);Xbe y(tx.image);
    auto base=analyze(original,limits,stop),after=analyze(y,limits,stop);analysis_gate(base);analysis_gate(after);
    require(y.entry()==original.entry()&&y.thunk()==original.thunk()&&y.imports_resolved()&&y.imports().size()==original.imports().size()&&
        after.instruction(relocated.entry),"Surface candidate identity differs");
    for(std::size_t i=0;i<y.imports().size();++i)require(y.imports()[i].slot==original.imports()[i].slot&&y.imports()[i].ordinal==original.imports()[i].ordinal,"Surface imports differ");
    std::size_t seen=0;
    for(auto& i:after.instructions)if(original.section(i.va)){
        auto old=base.instruction(i.va);require(old,"Unexpected decoded original surface instruction");
        auto h=std::find_if(out.hooks.begin(),out.hooks.end(),[&](auto& v){return v.site.call_va==i.va;});
        if(h==out.hooks.end())require(i==*old,"Unrelated surface instruction differs");
        else require(i.flow==Flow::call&&i.size==5&&i.target==h->wrapper_va&&after.instruction(h->wrapper_va),"Surface redirect differs");
        ++seen;
    }
    for(auto& h:out.hooks){
        auto b=y.read(h.wrapper_va,h.code.size()),call=y.read(h.site.call_va,5);
        require(b&&call&&eq(*b,h.code)&&eq(*call,h.redirect),"Surface hook readback differs");
        bool returns=h.site.kind==SurfaceHookKind::create||h.site.kind==SurfaceHookKind::texture||h.site.kind==SurfaceHookKind::release;
        auto tail=after.instruction(h.wrapper_va+static_cast<std::uint32_t>(h.code.size())-(returns?3u:5u));
        require(tail&&(returns?tail->flow==Flow::ret&&tail->size==3:tail->flow==Flow::jump&&tail->target==h.site.target),"Surface hook tail differs");
    }
    require(seen==base.instructions.size()&&eq(restore(y.bytes(),tx),x.bytes()),"Surface rollback or coverage differs");
    check(stop);out.transaction=std::move(tx);return out;
}
}
