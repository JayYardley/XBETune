#include "xbt/lifetime_install.hpp"
#include "patch_internal.hpp"
#include <algorithm>
#include <fstream>
#include <set>
#include <sstream>
namespace xbt {
namespace fs=std::filesystem;
namespace {
void require(bool b,const char* s){if(!b)throw Error(s);}
void check(std::stop_token s){require(!s.stop_requested(),"Lifetime installation cancelled");}
bool eq(View a,View b){return a.size()==b.size()&&std::equal(a.begin(),a.end(),b.begin());}
bool zero(View a){return std::all_of(a.begin(),a.end(),[](auto n){return n==0;});}
constexpr std::size_t journal_cap=34u*1024u*1024u;
Payload trusted(const LifetimeRequest& r){
    require((!r.mailbox||r.ledger)&&r.abi_reviewed&&r.payload_record.size()<=65536&&sha256(r.payload_record)==r.payload_hash,"Reviewed lifetime payload identity required");
    auto p=decode_payload(r.payload_record);require(p.entry_name==(r.mailbox?"xbt_lifetime_ledger_publish":r.ledger?"xbt_lifetime_ledger":"xbt_lifetime_record"),"Wrong lifetime payload ABI");return p;
}
std::vector<Component> parts(const Payload& p,bool mailbox){
    std::vector<Component> out{{"lifetime-payload",Role::code,static_cast<std::uint32_t>(p.code.size())},
        {"lifetime-wrappers",Role::code,24*128},{"lifetime-state",Role::data,lifetime_recorder_bytes}};
    if(mailbox)out.push_back({"lifetime-mailbox",Role::data,4116});return out;
}
const LocatedComponent& component(const WorkspaceReceipt& r,const char* name,Role role,std::size_t n){
    auto i=std::find_if(r.components.begin(),r.components.end(),[&](auto& c){return c.placement.part.name==name;});
    require(i!=r.components.end()&&i->placement.part.role==role&&i->placement.part.bytes>=n,"Missing lifetime workspace component");return *i;
}
void literals(const Xbe& x,const WorkspaceReceipt& r,const std::vector<LifetimeWrapper>& wrappers,std::stop_token stop){
    auto b=x.bytes();require(b.size()<=64u*1024u*1024u,"Lifetime literal scan exceeds budget");
    auto fixed=u32(b,0x110);require(fixed==0x178||fixed==0x180||fixed==0x184,"Unsupported header");
    std::set<std::uint32_t> sites;for(auto& w:wrappers)sites.insert(w.call_va);
    for(std::size_t i=0;i+4<=b.size();++i){
        if((i&0xffff)==0)check(stop);
        if(i>=0x104&&i+4<=fixed&&i%4)continue;
        auto v=u32(b,i);
        require(!(v>=r.code_va&&std::uint64_t(v)-r.code_va<r.code_bytes)&&
            !(v>=r.data_va&&std::uint64_t(v)-r.data_va<r.data_bytes),"Original literal references lifetime workspace");
        auto it=sites.upper_bound(v);
        require(it==sites.begin()||std::uint64_t(v)-*std::prev(it)>=6,"Original literal references lifetime hook");
    }
}
Bytes read(const fs::path& p,std::size_t cap){
    require(!fs::is_symlink(p)&&fs::is_regular_file(p)&&fs::file_size(p)<=cap,"Missing or oversized lifetime artifact");
    auto b=load(p);require(b.size()<=cap,"Lifetime artifact changed");return b;
}
void write(const fs::path& p,View b){
    require(!fs::exists(p)&&!fs::is_symlink(p),"Lifetime artifact exists");
    std::ofstream f(p,std::ios::binary|std::ios::out);
    require(bool(f)&&bool(f.write(reinterpret_cast<const char*>(b.data()),static_cast<std::streamsize>(b.size()))),"Lifetime artifact write failed");
    f.close();require(bool(f),"Lifetime artifact close failed");
}
Bytes manifest(const LifetimeInstall& r){
    Bytes b{'X','B','T','L','I','F','E',static_cast<std::uint8_t>(r.mailbox_va?3:r.ledger?2:1)};
    for(auto& h:{r.original,r.transaction.source,r.transaction.candidate})b.insert(b.end(),h.begin(),h.end());
    auto put=[&](std::uint32_t n){for(unsigned i=0;i<4;++i)b.push_back(static_cast<std::uint8_t>(n>>(8*i)));};
    put(r.state_va);put(static_cast<std::uint32_t>(r.wrappers.size()));
    for(auto& w:r.wrappers){put(w.call_va);put(w.slot);put(w.wrapper_va);}
    if(r.mailbox_va)put(r.mailbox_va);
    return b;
}
LifetimeExport identity(const LifetimeInstall& r){return {r.original,r.transaction.candidate,r.state_va,r.wrappers.size(),r.ledger,r.mailbox_va};}
LifetimeInstall rebuild(const fs::path& dir,const LifetimeRequest& req,const Limits& limits,std::stop_token stop){
    require(!fs::is_symlink(dir)&&fs::is_directory(dir),"Invalid lifetime directory");
    auto m=read(dir/"lifetime.xbtl",512);
    require(eq(read(dir/"complete.sha256",32),sha256(m)),"Incomplete lifetime export");
    auto candidate=read(dir/"default.xbe",32u*1024u*1024u);
    auto j=read(dir/"lifetime.xbtj",journal_cap);Xbe storage(restore(candidate,decode_journal(j)));
    auto receipt=read(dir/"workspace.xbtw",96u*1024u);
    auto r=install_lifetime_recorder(storage,receipt,req,limits,stop);
    require(eq(r.transaction.image,candidate)&&eq(encode_journal(r.transaction),j)&&eq(manifest(r),m),"Lifetime export reconstruction differs");
    return r;
}
std::string folded(std::string s){for(auto& c:s)if(c>='A'&&c<='Z')c=static_cast<char>(c+32);return s;}
}
std::vector<Component> lifetime_record_components(const LifetimeRequest& req){return parts(trusted(req),req.mailbox);}
LifetimeInstall install_lifetime_recorder(const Xbe& x,View receipt,const LifetimeRequest& req,
        const Limits& limits,std::stop_token stop){
    check(stop);auto p=trusted(req);auto r=decode_workspace_receipt(x,receipt);
    Xbe original(restore_workspace(x,r));require(original.hash()==req.source,"Lifetime original identity differs");
    auto& payload=component(r,"lifetime-payload",Role::code,p.code.size());
    auto& wrappers=component(r,"lifetime-wrappers",Role::code,24*128);
    auto& state=component(r,"lifetime-state",Role::data,lifetime_recorder_bytes);
    auto relocated=relocate_payload(p,payload.va);
    std::uint32_t mailbox=0;
    if(req.mailbox){auto& m=component(r,"lifetime-mailbox",Role::data,4116);auto v=x.read(m.va,4116);
        require(m.va%4==0&&v&&zero(*v),"Ledger mailbox not empty");mailbox=m.va;}
    auto ws=build_lifetime_wrappers(original,wrappers.va,state.va,relocated.entry,req.abi_reviewed,limits,stop,req.ledger,mailbox);
    literals(original,r,ws,stop);
    auto reserved=x.read(state.va,lifetime_recorder_bytes);require(reserved&&zero(*reserved),"Lifetime state not empty");
    std::vector<Recipe> rows;
    rows.push_back({"lifetime-payload",payload.va,Bytes(relocated.code.size()),std::move(relocated.code),"lifetime",{},{}});
    std::set<std::uint32_t> sites;
    for(auto& w:ws){
        check(stop);auto id=std::to_string(w.call_va);sites.insert(w.call_va);
        auto b=x.read(w.call_va,6);require(b&&eq(*b,w.original_call),"Workspace import call differs");
        rows.push_back({"wrapper-"+id,w.wrapper_va,Bytes(w.code.size()),w.code,"lifetime",{"lifetime-payload"},{}});
        rows.push_back({"hook-"+id,w.call_va,w.original_call,w.redirect,"lifetime",{"wrapper-"+id},{}});
    }
    auto tx=detail::apply_transaction(x,x.hash(),rows,true,stop);
    Xbe y(tx.image);auto before=analyze(original,limits,stop),after=analyze(y,limits,stop);
    require(!after.cancelled&&!after.budget_exhausted&&!after.ambiguous&&
        y.entry()==original.entry()&&y.thunk()==original.thunk()&&y.imports_resolved()&&y.imports().size()==original.imports().size(),
        "Lifetime candidate topology incomplete");
    for(std::size_t i=0;i<y.imports().size();++i)
        require(y.imports()[i].slot==original.imports()[i].slot&&y.imports()[i].ordinal==original.imports()[i].ordinal,"Lifetime candidate imports differ");
    std::set<std::uint32_t> nops;for(auto& w:ws)nops.insert(w.call_va+5);
    std::size_t count=0;
    for(auto& i:after.instructions){
        if(!original.section(i.va))continue;
        if(nops.contains(i.va)){auto b=y.read(i.va,1);require(i.size==1&&i.flow==Flow::normal&&b&&(*b)[0]==0x90,"Hook padding differs");continue;}
        auto old=before.instruction(i.va);require(old,"Unexpected original instruction");
        if(sites.contains(i.va)){
            auto it=std::find_if(ws.begin(),ws.end(),[&](auto& w){return w.call_va==i.va;});
            require(it!=ws.end()&&i.flow==Flow::call&&i.size==5&&i.target==it->wrapper_va,"Lifetime redirect differs");
        }else require(i==*old,"Original instruction changed");
        ++count;
    }
    require(count==before.instructions.size()&&after.instruction(relocated.entry),"Lifetime reachable coverage differs");
    for(auto& w:ws){
        auto a=y.read(w.wrapper_va,w.code.size()),b=y.read(w.call_va,6);
        require(a&&b&&eq(*a,w.code)&&eq(*b,w.redirect)&&after.instruction(w.wrapper_va),"Installed lifetime code differs");
    }
    require(eq(restore(y.bytes(),tx),x.bytes()),"Lifetime rollback differs");check(stop);
    return {std::move(tx),original.hash(),state.va,std::move(ws),req.ledger,mailbox};
}
LifetimeExport export_lifetime_recorder(const fs::path& path,const fs::path& dir,const LifetimeRequest& req,
    const AllocationRunner& runner,const Limits& limits,std::stop_token stop){
    auto p=trusted(req);Xbe original=Xbe::open(path);require(original.hash()==req.source,"Lifetime source differs");
    require(!fs::exists(dir)&&!fs::is_symlink(dir),"Choose fresh lifetime directory");
    auto allocation=allocate_workspace(original,parts(p,req.mailbox),runner,32768,stop);
    auto receipt=encode_workspace_receipt(allocation.receipt);
    auto r=install_lifetime_recorder(Xbe(std::move(allocation.image)),receipt,req,limits,stop);
    auto j=encode_journal(r.transaction),m=manifest(r);check(stop);
    require(fs::create_directory(dir),"Choose fresh lifetime directory");
    write(dir/"default.xbe",r.transaction.image);write(dir/"lifetime.xbtj",j);write(dir/"workspace.xbtw",receipt);write(dir/"lifetime.xbtl",m);
    require(eq(read(dir/"default.xbe",32u*1024u*1024u),r.transaction.image)&&eq(read(dir/"lifetime.xbtj",journal_cap),j)&&
        eq(read(dir/"workspace.xbtw",96u*1024u),receipt)&&eq(read(dir/"lifetime.xbtl",512),m)&&Xbe::open(path).hash()==original.hash(),
        "Lifetime export readback differs");
    check(stop);write(dir/"complete.sha256",sha256(m));
    return identity(rebuild(dir,req,limits,stop));
}
LifetimeExport verify_lifetime_recorder(const fs::path& dir,const LifetimeRequest& req,const Limits& limits,std::stop_token stop){
    return identity(rebuild(dir,req,limits,stop));
}
LifetimeCapture capture_lifetime_recorder(Monitor& monitor,const fs::path& dir,const LifetimeRequest& req,
        std::string_view path,const Limits& limits,std::stop_token stop){
    require(!req.mailbox,"Mailbox mode requires retail report delivery, not legacy capture");
    auto r=rebuild(dir,req,limits,stop);Xbe candidate(r.transaction.image);
    auto expected=folded(console_path(path));auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(120);
    auto budget=[&]{check(stop);require(std::chrono::steady_clock::now()<deadline,"Lifetime capture deadline exceeded");};
    auto running=monitor.running_image();require(folded(running)==expected,"Running lifetime title differs");
    auto regions=monitor.regions();
    auto title=[&]{budget();require(folded(monitor.running_image())==expected,"Running title changed");};
    auto memory=[&](std::uint32_t va,std::size_t n){
        Bytes b;for(std::size_t i=0;i<n;i+=64){budget();auto v=monitor.memory(va+static_cast<std::uint32_t>(i),std::min<std::size_t>(64,n-i),regions);b.insert(b.end(),v.begin(),v.end());}return b;
    };
    auto signatures=[&]{
        title();for(auto& c:r.transaction.journal){
            if(c.offset<candidate.headers())continue;
            auto va=candidate.address(c.offset,c.after.size());
            require(va&&candidate.section(*va)&&candidate.section(*va)->executable()&&eq(memory(*va,c.after.size()),c.after),"Live lifetime code differs");
        }title();
    };
    budget();require(monitor.running_hash(running,candidate.bytes().size())==candidate.hash(),"Running lifetime disk identity differs");
    signatures();auto first=memory(r.state_va,lifetime_recorder_bytes),second=memory(r.state_va,lifetime_recorder_bytes);signatures();
    budget();require(monitor.running_hash(running,candidate.bytes().size())==candidate.hash(),"Lifetime disk identity changed");signatures();
    if(req.ledger)return {identity(r),{},decode_lifetime_ledger(first,second)};
    auto snapshot=decode_lifetime_recorder(first,second);
    if(snapshot.usable)for(auto& c:snapshot.calls)
        require(std::any_of(r.wrappers.begin(),r.wrappers.end(),[&](auto& w){return w.call_va==c.call_va;}),"Unknown live recorder site");
    return {identity(r),std::move(snapshot),{}};
}
std::string lifetime_capture_json(const LifetimeCapture& c){
    if(c.identity.ledger){
        require(c.ledger.has_value(),"Missing ledger capture");
        return "{\"source_sha256\":\""+hex(c.identity.source)+"\",\"candidate_sha256\":\""+hex(c.identity.candidate)+
            "\",\"hook_count\":"+std::to_string(c.identity.hook_count)+",\"ledger\":"+ledger_json(*c.ledger)+",\"guest_verified\":false}";
    }
    std::ostringstream o;o<<"{\"schema\":\"xbetune-native-lifetime-capture-v1\",\"source_sha256\":\""<<hex(c.identity.source)
        <<"\",\"candidate_sha256\":\""<<hex(c.identity.candidate)<<"\",\"hook_count\":"<<c.identity.hook_count
        <<",\"coherent\":"<<(c.snapshot.coherent?"true":"false")<<",\"usable\":"<<(c.snapshot.usable?"true":"false")
        <<",\"faults\":"<<c.snapshot.faults<<",\"events\":"<<c.snapshot.calls.size()<<",\"reason\":"<<json_string(c.snapshot.reason)
        <<",\"guest_verified\":false,\"physical_memory_measured\":false}";return o.str();
}
}
