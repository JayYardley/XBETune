#include "xbt/arena_highwater.hpp"
#include "xbt/arena_dependency.hpp"
#include "patch_internal.hpp"
#include <algorithm>
#include <map>
#include <set>
#include <sstream>
namespace xbt {
namespace {
void require(bool b,const char* why){if(!b)throw Error(why);}
bool eq(View a,View b){return a.size()==b.size()&&std::equal(a.begin(),a.end(),b.begin());}
bool zero(View a){return std::all_of(a.begin(),a.end(),[](auto v){return v==0;});}
bool capacity_ok(std::uint32_t n){return n&&n%4096==0&&n<=128u*1024u*1024u;}
Payload trusted(const ArenaHighwaterRequest& r){
    require(r.review.pointer_semantics_reviewed&&r.integer_context_reviewed&&capacity_ok(r.review.capacity_bytes)&&
        r.review.pointer_slot!=r.review.cursor_slot&&r.review.pointer_slot!=r.review.limit_slot&&
        r.review.cursor_slot!=r.review.limit_slot&&
        r.payload_record.size()<=65536&&sha256(r.payload_record)==r.payload_hash,"Reviewed arena and payload required");
    auto p=decode_payload(r.payload_record);require(p.entry_name==(r.mailbox?"xbt_arena_highwater_publish":"xbt_arena_highwater"),"Wrong arena payload ABI");return p;
}
const LocatedComponent& component(const WorkspaceReceipt& r,const char* name,Role role,std::size_t bytes){
    auto i=std::find_if(r.components.begin(),r.components.end(),[&](auto& c){return c.placement.part.name==name;});
    require(i!=r.components.end()&&i->placement.part.role==role&&i->placement.part.bytes>=bytes,"Missing arena component");return *i;
}
void word(Bytes& b,std::uint32_t n){for(unsigned i=0;i<4;++i)b.push_back(static_cast<std::uint8_t>(n>>(8*i)));}
void transfer(Bytes& b,std::uint32_t base,std::uint8_t op,std::uint32_t target){
    b.push_back(op);auto d=std::int64_t(target)-static_cast<std::int64_t>(std::uint64_t(base)+b.size()+4);
    require(d>=INT32_MIN&&d<=INT32_MAX,"Arena relative transfer outside range");word(b,static_cast<std::uint32_t>(d));
}
Bytes wrapper(std::uint32_t va,std::uint32_t site,std::uint32_t state,std::uint32_t entry,const ArenaReview& r,View original,std::uint32_t mailbox){
    // Replay exact five-byte MOV [cursor], EAX before saving flags and
    // registers. MOV itself does not change flags. Payload integer-only.
    Bytes b(original.begin(),original.end());
    auto emit=[&](std::initializer_list<std::uint8_t> v){b.insert(b.end(),v);};
    emit({0x9c,0x60,0xfc});
    if(mailbox){emit({0x6a,13,0x68});word(b,mailbox);}
    emit({0x68});word(b,r.capacity_bytes);
    emit({0xff,0x35});word(b,r.limit_slot);
    emit({0x50,0xff,0x35});word(b,r.pointer_slot);
    emit({0x68});word(b,state);transfer(b,va,0xe8,entry);
    emit({0x83,0xc4,static_cast<std::uint8_t>(mailbox?28:20),0x61,0x9d});transfer(b,va,0xe9,site+5);
    return b;
}
void literal_gate(const Xbe& x,const WorkspaceReceipt& r,const std::set<std::uint32_t>& stores,std::stop_token stop){
    auto b=x.bytes();require(b.size()<=64u*1024u*1024u,"Arena literal scan exceeds budget");
    auto fixed=u32(b,0x110);require(fixed==0x178||fixed==0x180||fixed==0x184,"Unsupported arena header");
    for(std::size_t i=0;i+4<=b.size();++i){
        if((i&0xffff)==0)require(!stop.stop_requested(),"Arena cancelled");
        if(i>=0x104&&i+4<=fixed&&i%4)continue;
        auto v=u32(b,i);
        require(!(v>=r.code_va&&std::uint64_t(v)-r.code_va<r.code_bytes)&&
            !(v>=r.data_va&&std::uint64_t(v)-r.data_va<r.data_bytes),"Arena workspace literal");
        auto s=stores.upper_bound(v);require(s==stores.begin()||std::uint64_t(v)-*std::prev(s)>=5,"Arena hook literal");
    }
}
}
ArenaPeak decode_arena_peak(View a,View b,std::uint32_t expected){
    ArenaPeak r;
    auto fail=[&](const char* s){r.reason=s;r.peak_bytes=0;r.last_bytes=0;r.capacity_bytes=0;return r;};
    if(!capacity_ok(expected)||a.size()!=arena_highwater_bytes||!eq(a,b))return fail("Arena snapshots differ or invalid capacity");
    if(u32(a,0))return fail("Arena recorder busy");
    r.coherent=true;r.faults=u32(a,4);r.updates=u32(a,8);
    if(r.faults||u32(a,28))return fail("Arena recorder fault");
    if(!r.updates)return fail("No observed cursor updates");
    auto peak=u32(a,12),last=u32(a,16),base=u32(a,20),cap=u32(a,24);
    if(!base||base%4||cap!=expected||std::uint64_t(base)+cap>0x80000000ull||last>peak||peak>cap)return fail("Invalid arena state");
    r.peak_bytes=peak;r.last_bytes=last;r.capacity_bytes=cap;r.usable=true;
    r.reason="Peak recorded at selected cursor stores; not complete writer or occupancy proof";return r;
}
bool arena_peak_progress(const ArenaPeak& a,const ArenaPeak& b){
    return a.coherent&&a.usable&&!a.faults&&b.coherent&&b.usable&&!b.faults&&a.capacity_bytes==b.capacity_bytes&&
        b.updates>=a.updates&&b.peak_bytes>=a.peak_bytes&&
        (b.updates!=a.updates||(b.peak_bytes==a.peak_bytes&&b.last_bytes==a.last_bytes));
}
std::string arena_peak_json(const ArenaPeak& r){
    std::ostringstream o;o<<"{\"schema\":\"xbetune-native-arena-peak-v1\",\"coherent\":"<<(r.coherent?"true":"false")
        <<",\"usable\":"<<(r.usable?"true":"false")<<",\"faults\":"<<r.faults<<",\"updates\":"<<r.updates
        <<",\"reason\":"<<json_string(r.reason)<<",\"all_writers_verified\":false,\"physical_memory_measured\":false,\"patch_authorized\":false";
    if(r.usable)o<<",\"observed_peak_bytes\":"<<r.peak_bytes<<",\"last_observed_bytes\":"<<r.last_bytes<<",\"capacity_bytes\":"<<r.capacity_bytes;
    o<<'}';return o.str();
}
std::vector<Component> arena_highwater_components(const ArenaHighwaterRequest& req){
    auto p=trusted(req);std::vector<Component> parts{{"arena-payload",Role::code,static_cast<std::uint32_t>(p.code.size())},
        {"arena-wrappers",Role::code,16*128},{"arena-state",Role::data,arena_highwater_bytes}};
    if(req.mailbox)parts.push_back({"arena-mailbox",Role::data,52});return parts;
}
ArenaHighwaterInstall install_arena_highwater(const Xbe& x,View receipt,const ArenaHighwaterRequest& req,
        const Limits& limits,std::stop_token stop){
    require(!stop.stop_requested(),"Arena cancelled");auto p=trusted(req);
    auto r=decode_workspace_receipt(x,receipt);Xbe original(restore_workspace(x,r));auto& review=req.review;
    require(original.hash()==review.scope.source,"Arena source differs");
    auto a=analyze(original,limits,stop);auto d=discover_arenas(original,a,stop);auto heaps=discover_heaps(original,a,stop);
    require(!d.incomplete&&!d.cancelled&&!d.truncated&&!heaps.analysis_incomplete,"Incomplete arena research");
    require(std::any_of(heaps.allocations.begin(),heaps.allocations.end(),[&](auto& l){return l.call_va==review.root_call&&l.nominal_bytes==review.capacity_bytes;}),
        "Arena root capacity differs");
    require(std::any_of(d.anchors.begin(),d.anchors.end(),[&](auto& l){return l.pointer_slot==review.pointer_slot&&!l.ambiguous&&l.allocation_calls.front()==review.root_call;}),
        "Arena root anchor differs");
    std::set<std::uint32_t> stores,known;
    for(auto& c:d.cursors)if(c.cursor_slot==review.cursor_slot){
        require(c.limit_slot==review.limit_slot,"Conflicting cursor boundary");
        stores.insert(c.store_va);known.insert(c.store_va);known.insert(c.load_va);
    }
    require(!stores.empty()&&stores.size()<=16,"Unsupported arena hook count");
    auto dependencies=discover_arena_dependencies(original,a,stop);
    if(!dependencies.incomplete)for(auto& g:dependencies.groups)
        if(g.root_call==review.root_call&&g.pointer_slot==review.pointer_slot&&g.cursor_slot==review.cursor_slot&&
            g.limit_slot==review.limit_slot&&g.capacity_bytes==review.capacity_bytes)known.insert(g.cursor_init);
    std::size_t unknown=0;for(auto ref:a.incoming(review.cursor_slot))if(ref.kind!=RefKind::absolute_memory||!known.contains(ref.from))++unknown;
    literal_gate(original,r,stores,stop);
    auto& code=component(r,"arena-wrappers",Role::code,16*128);
    auto& data=component(r,"arena-state",Role::data,arena_highwater_bytes);
    auto& payload=component(r,"arena-payload",Role::code,p.code.size());
    auto relocated=relocate_payload(p,payload.va);
    auto state=x.read(data.va,arena_highwater_bytes);require(data.va%4==0&&state&&zero(*state),"Arena state not empty");
    std::uint32_t mailbox=0;
    if(req.mailbox){auto& m=component(r,"arena-mailbox",Role::data,52);auto v=x.read(m.va,52);
        require(m.va%4==0&&v&&zero(*v),"Arena mailbox not empty");mailbox=m.va;}
    std::vector<Recipe> rows{{"arena-payload",payload.va,Bytes(relocated.code.size()),std::move(relocated.code),"arena",{},{}}};
    std::map<std::uint32_t,std::uint32_t> targets;std::uint32_t va=code.va;
    for(auto site:stores){
        require(!stop.stop_requested(),"Arena cancelled");
        auto b=x.read(site,5),old=original.read(site,5);auto ins=a.instruction(site);
        require(b&&old&&eq(*b,*old)&&ins&&ins->size==5&&ins->flow==Flow::normal&&(*b)[0]==0xa3&&u32(*b,1)==review.cursor_slot,
            "Arena store differs");
        auto body=wrapper(va,site,data.va,relocated.entry,review,*b,mailbox);require(body.size()<=128,"Arena wrapper too large");
        Bytes redirect;transfer(redirect,site,0xe9,va);auto id=std::to_string(site);
        rows.push_back({"arena-wrapper-"+id,va,Bytes(body.size()),std::move(body),"arena",{"arena-payload"},{}});
        rows.push_back({"arena-store-"+id,site,Bytes(b->begin(),b->end()),std::move(redirect),"arena",{"arena-wrapper-"+id},{}});
        targets.emplace(site,va);va+=128;
    }
    auto tx=detail::apply_transaction(x,x.hash(),rows,true,stop);Xbe y(tx.image);
    auto after=analyze(y,limits,stop);
    require(!after.cancelled&&!after.budget_exhausted&&!after.ambiguous&&after.instruction(relocated.entry)&&
        y.entry()==original.entry()&&y.thunk()==original.thunk()&&y.imports_resolved()&&y.imports().size()==original.imports().size(),"Arena candidate topology differs");
    for(std::size_t i=0;i<y.imports().size();++i)require(y.imports()[i].slot==original.imports()[i].slot&&y.imports()[i].ordinal==original.imports()[i].ordinal,"Arena imports differ");
    std::size_t seen=0;
    for(auto& i:after.instructions){
        if(!original.section(i.va))continue;
        auto old=a.instruction(i.va);require(old,"Unexpected original arena instruction");
        if(auto target=targets.find(i.va);target!=targets.end()){
            require(i.size==5&&i.flow==Flow::jump&&i.target==target->second&&after.instruction(target->second),"Arena redirect differs");
            auto b=original.read(i.va,5);auto body=wrapper(target->second,i.va,data.va,relocated.entry,review,*b,mailbox);
            auto actual=y.read(target->second,body.size());
            auto tail=after.instruction(target->second+static_cast<std::uint32_t>(body.size())-5);
            require(actual&&eq(*actual,body)&&tail&&tail->flow==Flow::jump&&tail->target==i.va+5,"Arena replay or return differs");
        }else require(i==*old,"Unrelated original instruction changed");
        ++seen;
    }
    require(seen==a.instructions.size()&&eq(restore(y.bytes(),tx),x.bytes())&&!stop.stop_requested(),"Arena rollback or coverage differs");
    return {std::move(tx),original.hash(),data.va,relocated.entry,{stores.begin(),stores.end()},unknown,mailbox};
}
}
