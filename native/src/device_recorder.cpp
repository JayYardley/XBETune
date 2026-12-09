#include "xbt/device_recorder.hpp"
#include "patch_internal.hpp"
#include <algorithm>
#include <map>
#include <set>
#include <sstream>
namespace xbt {
namespace {
void require(bool b,const char* msg){if(!b)throw Error(msg);}
bool eq(View a,View b){return a.size()==b.size()&&std::equal(a.begin(),a.end(),b.begin());}
bool zero(View a){return std::all_of(a.begin(),a.end(),[](auto v){return v==0;});}
constexpr std::uint32_t max_hooks=16,wrapper_bytes=128;
Payload trusted(const DeviceRecordRequest& r){
    require(r.abi_reviewed&&r.integer_context_reviewed&&r.prefix_read_reviewed&&
        r.payload_record.size()<=65536&&sha256(r.payload_record)==r.payload_hash,"Reviewed device recorder required");
    require(!r.retained||r.mailbox,"Retained device mode requires mailbox");
    auto p=decode_payload(r.payload_record);require(p.entry_name==(r.retained?"xbt_device_record_retained":r.mailbox?"xbt_device_record_publish":"xbt_device_record"),"Wrong device payload");return p;
}
const LocatedComponent& component(const WorkspaceReceipt& r,const char* name,Role role,std::size_t bytes){
    auto i=std::find_if(r.components.begin(),r.components.end(),[&](auto& c){return c.placement.part.name==name;});
    require(i!=r.components.end()&&i->placement.part.role==role&&i->placement.part.bytes>=bytes,"Missing device recorder component");return *i;
}
void word(Bytes& b,std::uint32_t n){for(unsigned i=0;i<4;++i)b.push_back(static_cast<std::uint8_t>(n>>(8*i)));}
void call(Bytes& b,std::uint32_t va,std::uint32_t target){
    b.push_back(0xe8);auto d=std::int64_t(target)-static_cast<std::int64_t>(std::uint64_t(va)+b.size()+4);
    require(d>=INT32_MIN&&d<=INT32_MAX,"Device relative call outside range");word(b,static_cast<std::uint32_t>(d));
}
DeviceHook make_hook(const DeviceRequest& r,std::uint32_t va,std::uint32_t state,std::uint32_t entry,std::uint32_t mailbox){
    unsigned argc=0,index=0;
    if(r.api=="Direct3D_CreateDevice"){argc=6;index=4;}
    else if(r.api=="Direct3D_CreateDevice_16"){argc=4;index=3;}
    else if(r.api=="Direct3D_CreateDevice_4"||r.api=="D3DDevice_Reset")argc=1;
    require(argc,"Unsupported device ABI");
    DeviceHook h{r.call_va,r.target,va,state,argc,index,{},{},mailbox};
    auto& b=h.code;auto emit=[&](std::initializer_list<std::uint8_t> bytes){b.insert(b.end(),bytes);};
    // At entry [esp+4] is first original argument. PUSHFD/PUSHAD
    // save 36 bytes; after pushing result=0 the parameter is +44+4*i.
    emit({0x9c,0x60,0xfc});
    if(mailbox){emit({0x6a,25,0x68});word(b,mailbox);}
    emit({0x6a,0,0xff,0x74,0x24,static_cast<std::uint8_t>(44+index*4+(mailbox?8:0)),0x6a,0,0x68});
    word(b,state);call(b,va,entry);emit({0x83,0xc4,static_cast<std::uint8_t>(mailbox?24:16),0x61,0x9d});
    // Preserve original args by copying the stdcall frame. The target
    // consumes copies. No change to request, output pointer or EAX result.
    for(unsigned i=0;i<argc;++i)emit({0xff,0x74,0x24,static_cast<std::uint8_t>(argc*4)});
    call(b,va,r.target);
    emit({0x9c,0x60,0xfc});
    if(mailbox){emit({0x6a,25,0x68});word(b,mailbox);}
    emit({0x50,0x6a,0,0x6a,1,0x68});word(b,state);
    call(b,va,entry);emit({0x83,0xc4,static_cast<std::uint8_t>(mailbox?24:16),0x61,0x9d,0xc2,static_cast<std::uint8_t>(argc*4),0});
    require(b.size()<=wrapper_bytes,"Device wrapper too large");call(h.redirect,r.call_va,va);return h;
}
void literals(const Xbe& x,const WorkspaceReceipt& r,const std::set<std::uint32_t>& sites,std::stop_token stop){
    auto b=x.bytes();require(b.size()<=64u*1024u*1024u,"Device literal scan exceeds budget");
    auto fixed=u32(b,0x110);require(fixed==0x178||fixed==0x180||fixed==0x184,"Unsupported header");
    for(std::size_t i=0;i+4<=b.size();++i){
        if((i&0xffff)==0)require(!stop.stop_requested(),"Device recorder cancelled");
        if(i>=0x104&&i+4<=fixed&&i%4)continue;
        auto v=u32(b,i);
        if((v>=r.code_va&&std::uint64_t(v)-r.code_va<r.code_bytes)||
            (v>=r.data_va&&std::uint64_t(v)-r.data_va<r.data_bytes))
            throw Error("Original literal aliases device workspace at file offset "+std::to_string(i)+" (word "+std::to_string(v)+")");
        auto it=sites.upper_bound(v);require(it==sites.begin()||std::uint64_t(v)-*std::prev(it)>=5,"Original literal aliases device hook");
    }
}
}
DeviceSnapshot decode_device_record(View a,View b){
    DeviceSnapshot r;
    auto fail=[&](const char* why){r.reason=why;return r;};
    if(a.size()!=device_record_bytes||!eq(a,b))return fail("Device snapshots differ");
    if(u32(a,0))return fail("Device recorder busy");
    r.coherent=true;r.faults=u32(a,4);r.started=u32(a,8);r.completed=u32(a,12);
    if(r.faults||u32(a,72)||u32(a,76)||r.completed>r.started||r.started-r.completed>1)return fail("Invalid or faulted device record");
    if(!r.started){if(!zero(a.subspan(16)))return fail("Dirty unused device record");return fail("No device call observed");}
    r.pending=r.started!=r.completed;
    if(r.pending&&u32(a,16))return fail("Unexpected pending result");
    if(!r.pending)r.result=u32(a,16);
    for(std::uint32_t i=0;i<13;++i)r.fields.push_back({i*4,u32(a,20+i*4),0});
    DisplayBudget d;d.color.width=r.fields[0].value;d.color.height=r.fields[1].value;d.color.format=r.fields[2].value;
    d.backbuffers=r.fields[3].value;d.color.sample_mode=r.fields[4].value;
    if(r.fields[8].value<=1)d.auto_depth=r.fields[8].value!=0;
    d.depth_format=r.fields[9].value;r.budget=display_cost(d);
    r.usable=true;r.reason=r.pending?"Entered device call; return not yet observed":"Device call returned; effective graphics state unverified";return r;
}
std::string device_record_json(const DeviceSnapshot& r){
    std::ostringstream o;o<<"{\"schema\":\"xbetune-native-device-record-v1\",\"coherent\":"<<(r.coherent?"true":"false")
        <<",\"usable\":"<<(r.usable?"true":"false")<<",\"faults\":"<<r.faults<<",\"started\":"<<r.started<<",\"completed\":"<<r.completed
        <<",\"reason\":"<<json_string(r.reason)<<",\"effective_raster_verified\":false,\"physical_memory_measured\":false,\"patch_authorized\":false";
    if(r.usable){
        o<<",\"pending\":"<<(r.pending?"true":"false")<<",\"return_bits\":";
        if(r.result)o<<*r.result;else o<<"null";
        o<<",\"requested_fields\":[";bool comma=false;for(auto& f:r.fields){if(comma)o<<',';comma=true;o<<"{\"offset\":"<<f.offset<<",\"value\":"<<f.value<<'}';}
        o<<"],\"nominal_known_bytes\":";if(r.budget)o<<r.budget->known_bytes;else o<<"null";
    }o<<'}';return o.str();
}
std::vector<Component> device_record_components(const DeviceRecordRequest& req){
    auto p=trusted(req);std::vector<Component> parts{{"device-payload",Role::code,static_cast<std::uint32_t>(p.code.size())},
        {"device-wrappers",Role::code,max_hooks*wrapper_bytes},{"device-state",Role::data,max_hooks*device_record_bytes}};
    if(req.mailbox)parts.push_back({"device-mailboxes",Role::data,max_hooks*100});return parts;
}
DeviceRecordInstall install_device_recorder(const Xbe& x,View receipt,const DeviceRecordRequest& req,
        const Limits& limits,std::stop_token stop){
    auto p=trusted(req);auto r=decode_workspace_receipt(x,receipt);Xbe original(restore_workspace(x,r));
    require(original.hash()==req.symbols.source&&!stop.stop_requested(),"Device recorder source differs or cancelled");
    auto research=discover_device_requests(original,req.symbols,limits,stop);
    require(!research.incomplete&&!research.cancelled&&!research.truncated&&!research.requests.empty()&&research.requests.size()<=max_hooks,
        "Incomplete or unsupported device call coverage");
    auto& wrappers=component(r,"device-wrappers",Role::code,max_hooks*wrapper_bytes);
    auto& state=component(r,"device-state",Role::data,max_hooks*device_record_bytes);
    auto& payload=component(r,"device-payload",Role::code,p.code.size());
    auto relocated=relocate_payload(p,payload.va);
    auto reserved=x.read(state.va,max_hooks*device_record_bytes);
    require(state.va%4==0&&wrappers.va%16==0&&reserved&&zero(*reserved),"Device state or alignment differs");
    std::uint32_t mailbox=0;
    if(req.mailbox){auto& m=component(r,"device-mailboxes",Role::data,max_hooks*100);auto v=x.read(m.va,max_hooks*100);
        require(m.va%4==0&&v&&zero(*v),"Device mailboxes not empty");mailbox=m.va;}
    std::set<std::uint32_t> sites;
    for(auto& q:research.requests)require(sites.insert(q.call_va).second,"Duplicate device site");
    literals(original,r,sites,stop);
    std::vector<Recipe> rows{{"device-payload",payload.va,Bytes(relocated.code.size()),std::move(relocated.code),"device",{},{}}};
    std::vector<DeviceHook> hooks;
    auto a=analyze(original,limits,stop);std::uint32_t va=wrappers.va,sv=state.va;
    for(auto& q:research.requests){
        require(!stop.stop_requested(),"Device recorder cancelled");
        auto h=make_hook(q,va,sv,relocated.entry,mailbox);auto before=x.read(q.call_va,5),old=original.read(q.call_va,5);
        require(before&&old&&eq(*before,*old),"Device original call differs");
        auto id=std::to_string(q.call_va);
        rows.push_back({"device-wrapper-"+id,va,Bytes(h.code.size()),h.code,"device",{"device-payload"},{}});
        rows.push_back({"device-call-"+id,q.call_va,Bytes(before->begin(),before->end()),h.redirect,"device",{"device-wrapper-"+id},{}});
        hooks.push_back(std::move(h));va+=wrapper_bytes;sv+=device_record_bytes;if(mailbox)mailbox+=100;
    }
    auto tx=detail::apply_transaction(x,x.hash(),rows,true,stop);Xbe y(tx.image);auto after=analyze(y,limits,stop);
    require(!a.cancelled&&!a.budget_exhausted&&!a.ambiguous&&!after.cancelled&&!after.budget_exhausted&&!after.ambiguous&&
        y.entry()==original.entry()&&y.thunk()==original.thunk()&&y.imports_resolved()&&y.imports().size()==original.imports().size()&&
        after.instruction(relocated.entry),"Device candidate topology incomplete");
    for(std::size_t i=0;i<y.imports().size();++i)require(y.imports()[i].slot==original.imports()[i].slot&&y.imports()[i].ordinal==original.imports()[i].ordinal,"Device imports differ");
    std::size_t seen=0;
    for(auto& i:after.instructions){
        if(!original.section(i.va))continue;
        auto old=a.instruction(i.va);require(old,"Unexpected original device instruction");
        if(sites.contains(i.va)){
            auto h=std::find_if(hooks.begin(),hooks.end(),[&](auto& k){return k.call_va==i.va;});
            require(h!=hooks.end()&&i.size==5&&i.flow==Flow::call&&i.target==h->wrapper_va&&after.instruction(h->wrapper_va),"Device redirect differs");
        }else require(i==*old,"Unrelated device instruction changed");
        ++seen;
    }
    for(auto& h:hooks){
        auto b=y.read(h.wrapper_va,h.code.size()),c=y.read(h.call_va,5);
        require(b&&c&&eq(*b,h.code)&&eq(*c,h.redirect),"Device hook readback differs");
        auto tail=after.instruction(h.wrapper_va+static_cast<std::uint32_t>(h.code.size())-3);
        require(tail&&tail->flow==Flow::ret&&tail->size==3,"Device wrapper return differs");
    }
    require(seen==a.instructions.size()&&eq(restore(y.bytes(),tx),x.bytes())&&!stop.stop_requested(),"Device rollback or coverage differs");
    return {std::move(tx),original.hash(),relocated.entry,std::move(hooks)};
}
}
