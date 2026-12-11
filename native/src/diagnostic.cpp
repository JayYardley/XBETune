#include "xbt/diagnostic.hpp"
#include "patch_internal.hpp"
#include <algorithm>
#include <array>
#include <set>
#include <limits>
#include <capstone/capstone.h>
#include <capstone/x86.h>
namespace xbt {
namespace {
void require(bool v,const char* why){if(!v)throw Error(why);}
void check(std::stop_token s){require(!s.stop_requested(),"Diagnostic cancelled");}
void put(Bytes& b,std::uint32_t n){for(unsigned i=0;i<4;++i)b.push_back(static_cast<std::uint8_t>(n>>(8*i)));}
void write(Bytes& b,std::size_t off,std::uint32_t n){for(unsigned i=0;i<4;++i)b.at(off+i)=static_cast<std::uint8_t>(n>>(8*i));}
bool eq(View a,View b){return a.size()==b.size()&&std::equal(a.begin(),a.end(),b.begin());}
std::uint32_t displacement(std::uint32_t next,std::uint32_t target){
    auto d=std::int64_t(target)-next;
    require(d>=INT32_MIN&&d<=INT32_MAX,"Relative transfer exceeds signed range");
    return static_cast<std::uint32_t>(d);
}
Bytes call_bytes(std::uint32_t site,std::uint32_t target){
    Bytes b{0xe8};put(b,displacement(site+5,target));return b;
}
struct Code{
    std::uint32_t va;
    Bytes bytes;
    void emit(std::initializer_list<std::uint8_t> data){bytes.insert(bytes.end(),data);}
    void word(std::uint32_t n){put(bytes,n);}
    void transfer(std::uint8_t op,std::uint32_t target){
        emit({op});word(displacement(va+static_cast<std::uint32_t>(bytes.size())+4,target));
    }
};
Bytes wrapper(std::uint32_t va,std::uint32_t state,std::uint32_t target,
              std::uint32_t entry,const std::array<std::uint32_t,3>& slots){
    Code c{va,{}};
    // Counter path touches only flags and the private aligned word.
    c.emit({0x9c,0xf0,0xff,0x05});c.word(state);
    if(!entry){c.emit({0x9d});c.transfer(0xe9,target);return c.bytes;}
    c.emit({0x60,0xfc,0x31,0xc0,0xba,1,0,0,0,0xf0,0x0f,0xb1,0x15});c.word(state+4);
    c.emit({0x0f,0x85});auto skip=c.bytes.size();c.word(0);
    // Save original saved-register frame in nonvolatile EBP. Align
    // FXSAVE and cdecl call stack; four arguments total sixteen bytes.
    c.emit({0x89,0xe5,0x83,0xe4,0xf0,0x81,0xec,0,2,0,0,0x0f,0xae,0x04,0x24});
    for(auto i=slots.rbegin();i!=slots.rend();++i){c.emit({0xff,0x35});c.word(*i);}
    c.emit({0x68});c.word(state);c.transfer(0xe8,entry);
    c.emit({0x83,0xc4,0x10,0x0f,0xae,0x0c,0x24,0x89,0xec,0xc7,0x05});c.word(state+4);c.word(0);
    auto done=va+static_cast<std::uint32_t>(c.bytes.size());
    write(c.bytes,skip,displacement(va+static_cast<std::uint32_t>(skip)+4,done));
    c.emit({0x61,0x9d});c.transfer(0xe9,target);return c.bytes;
}
struct Decoder{
    csh h{};cs_insn* ins{};
    Decoder(){
        require(cs_open(CS_ARCH_X86,CS_MODE_32,&h)==CS_ERR_OK,"Cannot initialize hook verifier");
        if(cs_option(h,CS_OPT_DETAIL,CS_OPT_ON)!=CS_ERR_OK){cs_close(&h);throw Error("Hook detail unavailable");}
    }
    ~Decoder(){if(ins)cs_free(ins,1);if(h)cs_close(&h);}
};
void verify_wrapper(View b,std::uint32_t va,std::uint32_t target,std::uint32_t entry){
    Decoder d;d.ins=cs_malloc(d.h);require(d.ins!=nullptr,"Cannot allocate hook verifier");
    const auto* ptr=b.data();auto n=b.size();std::uint64_t address=va;
    std::vector<unsigned> ids;std::vector<std::uint32_t> sites;
    std::optional<std::uint32_t> skip;unsigned calls=0,jumps=0;
    while(n){
        require(cs_disasm_iter(d.h,&ptr,&n,&address,d.ins)&&d.ins->detail,"Invalid wrapper instruction");
        auto& i=*d.ins;auto& x=i.detail->x86;ids.push_back(i.id);sites.push_back(static_cast<std::uint32_t>(i.address));
        if(i.id==X86_INS_CALL||i.id==X86_INS_JMP||i.id==X86_INS_JNE){
            require(x.op_count==1&&x.operands[0].type==X86_OP_IMM,"Unexpected wrapper transfer");
            auto dest=static_cast<std::uint32_t>(x.operands[0].imm);
            if(i.id==X86_INS_CALL){require(entry&&dest==entry,"Wrapper payload target differs");++calls;}
            else if(i.id==X86_INS_JMP){require(!n&&dest==target,"Wrapper tail target differs");++jumps;}
            else{require(!skip,"Duplicate wrapper guard");skip=dest;}
        }
    }
    // Exact opcode skeleton verifies register save/restore, guard and tail.
    if(entry){
        const std::vector<unsigned> expected{X86_INS_PUSHFD,X86_INS_INC,X86_INS_PUSHAL,X86_INS_CLD,X86_INS_XOR,
          X86_INS_MOV,X86_INS_CMPXCHG,X86_INS_JNE,X86_INS_MOV,X86_INS_AND,X86_INS_SUB,X86_INS_FXSAVE,
          X86_INS_PUSH,X86_INS_PUSH,X86_INS_PUSH,X86_INS_PUSH,X86_INS_CALL,X86_INS_ADD,X86_INS_FXRSTOR,
          X86_INS_MOV,X86_INS_MOV,X86_INS_POPAL,X86_INS_POPFD,X86_INS_JMP};
        require(ids==expected&&calls==1&&skip==sites[21],"Wrapper metrics ABI skeleton differs");
    }else{
        const std::vector<unsigned> expected{X86_INS_PUSHFD,X86_INS_INC,X86_INS_POPFD,X86_INS_JMP};
        require(ids==expected&&!calls&&!skip,"Counter ABI skeleton differs");
    }
    require(jumps==1,"Missing original tail target");
}
bool original_code(const Xbe& x,std::uint32_t va,std::size_t n){
    auto s=x.section(va);return s&&s->executable()&&s->preloaded()&&x.offset(va,n);
}
void analysis_gate(const Xbe& x,const Analysis& a){
    require(a.source==x.hash()&&!a.cancelled&&!a.budget_exhausted&&!a.ambiguous&&!a.instructions.empty(),"Incomplete diagnostic analysis");
    for(auto issue:a.issues){
        auto b=x.read(issue.va,6);
        require(issue.kind==IssueKind::unresolved_transfer&&b&&(*b)[0]==0xff&&(*b)[1]==0x15&&
            std::any_of(x.imports().begin(),x.imports().end(),[&](auto k){return k.slot==u32(*b,2);}),
            "Unresolved original control-flow edge");
    }
}
const LocatedComponent& component(const WorkspaceReceipt& r,const std::string& name,Role role,std::size_t n){
    auto i=std::find_if(r.components.begin(),r.components.end(),[&](auto& c){return c.placement.part.name==name;});
    require(i!=r.components.end()&&i->placement.part.role==role&&i->placement.part.bytes>=n,"Missing or insufficient diagnostic component");
    return *i;
}
std::array<std::uint32_t,3> imports(const Xbe& x){
    std::array<std::uint32_t,3> slots{};constexpr std::array<std::uint32_t,3> ord{125,181,103};
    for(std::size_t i=0;i<ord.size();++i){
        for(auto k:x.imports())if(k.ordinal==ord[i]){
            auto s=x.section(k.slot);
            require(!slots[i]&&s&&s->preloaded()&&x.offset(k.slot,4),"Ambiguous or unavailable metrics import");
            slots[i]=k.slot;
        }
        require(slots[i]!=0,"Metrics requires existing clock, statistics and IRQL imports");
    }
    return slots;
}
void scan_literals(const Xbe& original,const WorkspaceReceipt& r,const std::set<std::uint32_t>& calls,std::stop_token stop){
    // Scan every byte offset in the original file, including undecoded
    // code and data; literal leads are conservative, computed aliases unknown.
    auto b=original.bytes();require(b.size()<=64u*1024u*1024u,"Diagnostic literal scan exceeds budget");
    const auto fixed=u32(b,0x110);
    require(fixed==0x178||fixed==0x180||fixed==0x184,"Unsupported literal scan header");
    for(std::size_t i=0;i+4<=b.size();++i){
        // Fixed XBE header fields are aligned DWORDs. Cross-field byte
        // windows (e.g. 0x10f) are not encoded pointer fields. All mapped
        // section bytes and remaining header bytes still receive bytewise scans.
        if(i>=0x104&&i+4<=fixed&&i%4!=0)continue;
        if((i&0xffff)==0)check(stop);
        auto v=u32(b,i);
        if((v>=r.code_va&&std::uint64_t(v)-r.code_va<r.code_bytes)||
           (v>=r.data_va&&std::uint64_t(v)-r.data_va<r.data_bytes))
            throw Error("Original literal references workspace");
        auto c=calls.upper_bound(v);
        if(c!=calls.begin()&&std::uint64_t(v)-*std::prev(c)<5)
            throw Error("Original literal references hook instruction");
    }
}
}
DiagnosticResult install_diagnostic(const Xbe& x,View receipt,const DiagnosticRequest& req,
                                    const Limits& limits,std::stop_token stop){
    check(stop);
    require(req.reviewed&&req.calls.size()>=1&&req.calls.size()<=16&&
        (req.mode==DiagnosticMode::counter||req.mode==DiagnosticMode::metrics),"Explicit bounded diagnostic review required");
    auto r=decode_workspace_receipt(x,receipt);Xbe original(restore_workspace(x,r));
    require(original.hash()==req.original_source,"Diagnostic source identity differs");
    auto a=analyze(original,limits,stop);analysis_gate(original,a);
    auto target=req.original_target;require(original_code(original,target,1)&&a.instruction(target),"Unknown original target");
    std::set<std::uint32_t> calls(req.calls.begin(),req.calls.end());
    require(calls.size()==req.calls.size(),"Duplicate diagnostic call");
    for(auto site:calls){
        check(stop);auto i=a.instruction(site);auto b=original.read(site,5);
        require(i&&i->flow==Flow::call&&i->size==5&&i->target==target&&
            original_code(original,site,5)&&b&&(*b)[0]==0xe8&&a.covers(site,5)&&
            eq(*b,call_bytes(site,target)),"Original direct call differs");
        for(std::uint32_t j=0;j<5;++j)require(a.incoming(site+j).empty(),"Alternate reference to hook instruction");
        require(site!=original.entry()&&site!=target,"Hook overlaps entry or target");
    }
    scan_literals(original,r,calls,stop);
    require(!req.mailbox||req.mode==DiagnosticMode::metrics,"Mailbox requires metrics mode");
    const auto bytes=req.mode==DiagnosticMode::metrics?(req.mailbox?420u:metrics_state_bytes):4u;
    const auto& state=component(r,req.state_component,Role::data,bytes);
    if(req.mailbox){
        auto zero=x.read(state.va,bytes);
        require(zero&&std::all_of(zero->begin(),zero->end(),[](auto v){return v==0;}),"Metrics state not zero");
    }
    const auto& code=component(r,req.wrapper_component,Role::code,14);
    require(state.va%4==0,"Diagnostic state alignment differs");
    std::vector<Recipe> rows;std::uint32_t entry=0;std::array<std::uint32_t,3> slots{};
    if(req.mode==DiagnosticMode::metrics){
        require(req.fx_context_reviewed&&req.payload_component!=req.wrapper_component&&req.payload_record.size()<=65536&&
            sha256(req.payload_record)==req.expected_record_hash,"Metrics payload or FXSAVE context not reviewed");
        auto p=decode_payload(req.payload_record);require(p.entry_name==(req.mailbox?"xbt_metrics_tick_publish":"xbt_native_metrics_tick"),"Unexpected metrics payload ABI");
        auto& loc=component(r,req.payload_component,Role::code,p.code.size());
        auto relocated=relocate_payload(p,loc.va);entry=relocated.entry;slots=imports(original);
        rows.push_back({"metrics-payload",loc.va,Bytes(relocated.code.size()),std::move(relocated.code),"diagnostic",{}, {}});
    }else require(req.payload_record.empty()&&req.payload_component.empty(),"Counter mode does not accept payloads");
    auto body=wrapper(code.va,state.va,target,entry,slots);
    require(body.size()<=code.placement.part.bytes,"Wrapper exceeds reserved component");
    verify_wrapper(body,code.va,target,entry);
    rows.push_back({"diagnostic-wrapper",code.va,Bytes(body.size()),body,"diagnostic",{}, {}});
    for(auto site:calls){
        auto b=x.read(site,5);require(b&&eq(*b,call_bytes(site,target)),"Workspace original call differs");
        rows.push_back({"hook-"+std::to_string(site),site,Bytes(b->begin(),b->end()),call_bytes(site,code.va),"diagnostic",{}, {}});
    }
    for(auto& row:rows)for(auto& other:rows)if(row.id!=other.id)row.dependencies.push_back(other.id);
    auto tx=detail::apply_transaction(x,x.hash(),rows,true,stop);
    Xbe y(tx.image);
    require(y.entry()==original.entry()&&y.thunk()==original.thunk()&&y.imports_resolved()&&y.imports().size()==original.imports().size(),"Candidate import identity differs");
    for(std::size_t i=0;i<y.imports().size();++i)
        require(y.imports()[i].slot==original.imports()[i].slot&&y.imports()[i].ordinal==original.imports()[i].ordinal,"Candidate imports differ");
    auto read=y.read(code.va,body.size());require(read&&eq(*read,body),"Candidate wrapper differs");
    verify_wrapper(*read,code.va,target,entry);
    for(auto site:calls){auto b=y.read(site,5);require(b&&eq(*b,call_bytes(site,code.va)),"Candidate hook differs");}
    // Independently traverse the actual candidate. All original instruction
    // boundaries and metadata must survive, except approved call targets.
    auto after=analyze(y,limits,stop);
    require(!after.cancelled&&!after.budget_exhausted&&!after.ambiguous,"Candidate diagnostic analysis incomplete");
    std::size_t seen=0;
    for(auto i:after.instructions){
        if(!original.section(i.va))continue;
        auto before=a.instruction(i.va);require(before,"Unexpected original instruction reached");
        if(calls.contains(i.va)){auto expected=*before;expected.target=code.va;require(i==expected,"Candidate call instruction differs");}
        else require(i==*before,"Original instruction topology differs");
        ++seen;
    }
    require(seen==a.instructions.size(),"Original reachable instruction coverage differs");
    auto tail=after.instruction(code.va+static_cast<std::uint32_t>(body.size())-5);
    require(tail&&tail->flow==Flow::jump&&tail->target==target,"Candidate original tail not reached");
    if(entry)require(after.instruction(entry)!=nullptr,"Candidate payload entry not reached");
    require(eq(restore(y.bytes(),tx),x.bytes()),"Diagnostic rollback differs");
    check(stop);
    return {std::move(tx),code.va,state.va,entry,bytes,target,{calls.begin(),calls.end()},req.mailbox?state.va+metrics_state_bytes:0u};
}
std::optional<MetricsSnapshot> coherent_metrics(View a,View b){
    if(a.size()!=metrics_state_bytes||!eq(a,b)||u32(a,4)!=0)return {};
    auto value=[&](std::size_t o)->std::optional<std::uint32_t>{auto n=u32(a,o);return n<=999?std::optional<std::uint32_t>(n):std::nullopt;};
    MetricsSnapshot m;
    auto initialized=u32(a,8),valid=u32(a,156);
    if(initialized>1||valid>1)return {};
    m.entries=u32(a,0);m.updates=u32(a,24);m.initialized=initialized==1;
    m.samples=u32(a,172);m.total_pages=u32(a,160);m.free_pages=u32(a,164);m.minimum_free_pages=u32(a,168);
    if(m.initialized){
        m.calls_per_second=value(36);m.interval_ms=value(52);
        for(std::size_t i=0;i<m.interval_history_ms.size();++i)m.interval_history_ms[i]=value(60+4*i);
    }
    if(valid){
        if(!m.initialized||!m.samples||!m.total_pages||m.total_pages>65536||
           m.free_pages>m.total_pages||m.minimum_free_pages>m.free_pages)return {};
        m.memory_valid=true;
        m.categories=MetricsMemoryCategories{u32(a,176),u32(a,180),u32(a,184),u32(a,188),u32(a,192),u32(a,196)};
    }
    return m;
}
}
