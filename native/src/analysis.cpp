#include "xbt/analysis.hpp"
#include <capstone/capstone.h>
#include <capstone/x86.h>
#include <algorithm>
#include <map>
#include <set>
#include <memory>
#include <sstream>
#include <tuple>

namespace xbt {
namespace {
struct Decoder {
    csh handle{};
    cs_insn* insn{};
    Decoder(){
        if(cs_open(CS_ARCH_X86,CS_MODE_32,&handle)!=CS_ERR_OK)throw Error("Capstone init failed");
        if(cs_option(handle,CS_OPT_DETAIL,CS_OPT_ON)!=CS_ERR_OK||
           cs_option(handle,CS_OPT_SKIPDATA,CS_OPT_OFF)!=CS_ERR_OK){cs_close(&handle);throw Error("Capstone detail unavailable");}
        insn=cs_malloc(handle);if(!insn){cs_close(&handle);throw Error("Capstone allocation failed");}
    }
    ~Decoder(){if(insn)cs_free(insn,1);if(handle)cs_close(&handle);}
    Decoder(const Decoder&)=delete;Decoder& operator=(const Decoder&)=delete;
};
bool executable(const Xbe& x,std::uint32_t va){auto s=x.section(va);return s&&s->executable()&&x.offset(va).has_value();}
std::optional<std::uint32_t> next(const Instruction& i){
    auto n=std::uint64_t(i.va)+i.size;if(n>UINT32_MAX)return {};return static_cast<std::uint32_t>(n);
}
bool falls(Flow f){return f==Flow::normal||f==Flow::call||f==Flow::conditional;}
bool direct_branch(Flow f){return f==Flow::jump||f==Flow::conditional;}
Flow flow(csh h,const cs_insn& i){
    if(cs_insn_group(h,&i,CS_GRP_RET)||cs_insn_group(h,&i,CS_GRP_IRET))return Flow::ret;
    if(cs_insn_group(h,&i,CS_GRP_CALL))return Flow::call;
    if(cs_insn_group(h,&i,CS_GRP_JUMP))return i.id==X86_INS_JMP||i.id==X86_INS_LJMP?Flow::jump:Flow::conditional;
    // LOOP/JCXZ variants may be categorized by the relative branch group.
    if(i.id==X86_INS_LOOP||i.id==X86_INS_LOOPE||i.id==X86_INS_LOOPNE||i.id==X86_INS_JCXZ||i.id==X86_INS_JECXZ||i.id==X86_INS_JRCXZ)return Flow::conditional;
    if(cs_insn_group(h,&i,CS_GRP_INT)||i.id==X86_INS_HLT||i.id==X86_INS_UD2||i.id==X86_INS_SYSCALL||i.id==X86_INS_SYSENTER||i.id==X86_INS_SYSEXIT||i.id==X86_INS_SYSRET)return Flow::terminal;
    return Flow::normal;
}
bool flat_memory(const x86_op_mem& m){return m.base==X86_REG_INVALID&&m.index==X86_REG_INVALID&&(m.segment==X86_REG_INVALID||m.segment==X86_REG_DS);}
}
const Instruction* Analysis::instruction(std::uint32_t va)const noexcept{
    auto i=std::lower_bound(instructions.begin(),instructions.end(),va,[](const auto& a,auto v){return a.va<v;});
    return i!=instructions.end()&&i->va==va?&*i:nullptr;
}
const Instruction* Analysis::containing(std::uint32_t va)const noexcept{
    auto i=std::upper_bound(instructions.begin(),instructions.end(),va,[](auto v,const auto& a){return v<a.va;});
    if(i==instructions.begin())return nullptr;
    --i;return std::uint64_t(va)-i->va<i->size?&*i:nullptr;
}
bool Analysis::covers(std::uint32_t va,std::size_t n)const noexcept{
    if(cancelled||budget_exhausted||ambiguous||!n||!within(va,n,0x100000000ull))return false;
    auto i=std::lower_bound(instructions.begin(),instructions.end(),va,[](const auto& a,auto v){return a.va<v;});
    auto end=std::uint64_t(va)+n,pos=std::uint64_t(va);
    for(;i!=instructions.end()&&pos<end;++i){if(i->va!=pos)return false;pos+=i->size;}
    return pos==end;
}
std::span<const Reference> Analysis::incoming(std::uint32_t target)const noexcept{
    auto first=std::lower_bound(references.begin(),references.end(),target,[](const auto& a,auto v){return a.to<v;});
    auto last=std::upper_bound(first,references.end(),target,[](auto v,const auto& a){return v<a.to;});
    return std::span<const Reference>(first,last);
}
Analysis analyze(const Xbe& x,const Limits& limits,std::stop_token stop,std::span<const std::uint32_t> seeds){
    if(limits.instructions>2000000||limits.references>4000000||limits.roots>131072||
       limits.work_items>4000000||limits.issues>131072||limits.function_visits>8000000)
        throw Error("Analysis budget exceeds supported limit");
    Analysis out;out.source=x.hash();
    if(stop.stop_requested()){out.cancelled=true;return out;}
    Decoder decoder;
    std::map<std::uint32_t,Instruction> decoded;
    std::set<std::uint32_t> roots,pending,attempted;
    std::map<std::uint32_t,std::uint32_t> imports;
    for(auto i:x.imports())imports.emplace(i.slot,i.ordinal);
    auto issue=[&](std::uint32_t va,IssueKind kind){
        if(out.issues.size()>=limits.issues){out.budget_exhausted=true;return;}
        out.issues.push_back({va,kind});
        if(kind==IssueKind::overlapping_decode)out.ambiguous=true;
    };
    auto enqueue=[&](std::uint32_t va,bool root){
        if(!executable(x,va)){issue(va,IssueKind::unmapped_target);return;}
        if(root&&!roots.contains(va)){
            if(roots.size()>=limits.roots){out.budget_exhausted=true;return;}
            roots.insert(va);
        }
        if(!attempted.contains(va)&&!pending.contains(va)){
            if(attempted.size()+pending.size()>=limits.work_items){out.budget_exhausted=true;return;}
            pending.insert(va);
        }
    };
    auto ref=[&](std::uint32_t from,std::uint32_t to,RefKind kind){
        if(out.references.size()>=limits.references){out.budget_exhausted=true;return;}
        out.references.push_back({from,to,kind});
    };
    if(x.build_type()!="unknown")enqueue(x.entry(),true);
    else issue(x.entry(),IssueKind::unmapped_target);
    if(seeds.size()>limits.roots)out.budget_exhausted=true;
    else for(auto s:seeds){if(stop.stop_requested())break;enqueue(s,true);}
    while(!pending.empty()&&!out.budget_exhausted){
        if(stop.stop_requested()){out.cancelled=true;break;}
        auto va=*pending.begin();pending.erase(pending.begin());
        if(!attempted.insert(va).second)continue;
        auto it=decoded.lower_bound(va);
        if(it!=decoded.end()&&it->first==va)continue;
        if(it!=decoded.begin()){
            auto& previous=std::prev(it)->second;
            if(std::uint64_t(previous.va)+previous.size>va){issue(va,IssueKind::overlapping_decode);continue;}
        }
        if(decoded.size()>=limits.instructions){out.budget_exhausted=true;break;}
        auto sec=x.section(va);
        if(!sec||!sec->executable()){issue(va,IssueKind::unmapped_target);continue;}
        auto remain=std::min(sec->vsize,sec->rawsize)-(va-sec->va);
        auto bytes=x.read(va,std::min<std::size_t>(15,remain));
        if(!bytes){issue(va,IssueKind::decode_failure);continue;}
        const auto* ptr=bytes->data();auto size=bytes->size();std::uint64_t addr=va;
        if(!cs_disasm_iter(decoder.handle,&ptr,&size,&addr,decoder.insn)||
           !decoder.insn->detail||decoder.insn->size==0||decoder.insn->size>15){
            issue(va,IssueKind::decode_failure);continue;
        }
        auto& ins=*decoder.insn;
        if(it!=decoded.end()&&std::uint64_t(va)+ins.size>it->first){issue(va,IssueKind::overlapping_decode);continue;}
        auto& detail=ins.detail->x86;
        Instruction item{va,ins.id,static_cast<std::uint8_t>(ins.size),flow(decoder.handle,ins),{},
            detail.encoding.imm_offset,detail.encoding.imm_size,detail.encoding.disp_offset,detail.encoding.disp_size};
        bool transfer=item.flow==Flow::call||direct_branch(item.flow);
        // Far transfers and computed jumps are not treated as near direct targets.
        if(transfer&&ins.id!=X86_INS_LCALL&&ins.id!=X86_INS_LJMP&&detail.op_count==1&&detail.operands[0].type==X86_OP_IMM){
            item.target=static_cast<std::uint32_t>(detail.operands[0].imm);
            ref(va,*item.target,item.flow==Flow::call?RefKind::call:RefKind::branch);
            enqueue(*item.target,item.flow==Flow::call);
        }else if(transfer)issue(va,IssueKind::unresolved_transfer);
        for(std::uint8_t j=0;j<detail.op_count;++j){
            auto& op=detail.operands[j];
            if(op.type==X86_OP_MEM&&flat_memory(op.mem)){
                auto a=static_cast<std::uint32_t>(op.mem.disp);
                if(x.offset(a))ref(va,a,imports.contains(a)?RefKind::kernel_slot:RefKind::absolute_memory);
            }else if(op.type==X86_OP_IMM&&!transfer&&op.size==4){
                auto a=static_cast<std::uint32_t>(op.imm);
                if(x.offset(a))ref(va,a,RefKind::address_literal);
            }
        }
        decoded.emplace(va,item);out.decoded_bytes+=item.size;
        if(falls(item.flow)){
            auto n=next(item);
            // Fallthrough is not permitted across file-backed section boundaries.
            if(n&&x.section(*n)==sec&&executable(x,*n))enqueue(*n,false);
            else issue(va,IssueKind::unmapped_target);
        }
    }
    if(stop.stop_requested())out.cancelled=true;
    out.instructions.reserve(decoded.size());
    for(auto& [va,i]:decoded){(void)va;out.instructions.push_back(i);}
    std::sort(out.references.begin(),out.references.end(),[](auto a,auto b){return std::tie(a.to,a.from,a.kind)<std::tie(b.to,b.from,b.kind);});
    out.references.erase(std::unique(out.references.begin(),out.references.end(),[](auto a,auto b){return a.to==b.to&&a.from==b.from&&a.kind==b.kind;}),out.references.end());
    // Recover per-root reachable instruction counts from the existing index.
    // Stop at other roots: possible tail calls, not proof of disjoint functions.
    std::size_t visits=0;
    for(auto root:roots){
        if(stop.stop_requested()){out.cancelled=true;break;}
        if(out.budget_exhausted||out.cancelled)break;
        FunctionLead f{root,0,false};
        std::set<std::uint32_t> seen;
        std::vector<std::uint32_t> todo{root};
        while(!todo.empty()){
            if(stop.stop_requested()){out.cancelled=true;f.partial=true;break;}
            auto va=todo.back();todo.pop_back();
            if(va!=root&&roots.contains(va)){f.partial=true;continue;}
            if(!seen.insert(va).second)continue;
            if(visits>=limits.function_visits){out.budget_exhausted=true;f.partial=true;break;}
            ++visits;
            auto i=out.instruction(va);if(!i){f.partial=true;continue;}
            ++f.reachable_instructions;
            if(direct_branch(i->flow)){if(i->target)todo.push_back(*i->target);else f.partial=true;}
            if(i->flow==Flow::call&&!i->target)f.partial=true;
            if(falls(i->flow)){if(auto n=next(*i);n&&x.section(*n)==x.section(va))todo.push_back(*n);else f.partial=true;}
        }
        out.functions.push_back(f);
    }
    return out;
}
std::string analysis_json(const Analysis& a){
    std::ostringstream o;
    o<<"{\"schema\":\"xbetune-native-analysis-v1\",\"source_sha256\":\""<<hex(a.source)
     <<"\",\"instructions\":"<<a.instructions.size()<<",\"decoded_bytes\":"<<a.decoded_bytes
     <<",\"references\":"<<a.references.size()<<",\"function_leads\":"<<a.functions.size()
     <<",\"issues\":"<<a.issues.size()<<",\"cancelled\":"<<(a.cancelled?"true":"false")
     <<",\"budget_exhausted\":"<<(a.budget_exhausted?"true":"false")
     <<",\"ambiguous\":"<<(a.ambiguous?"true":"false")
     <<",\"complete_function_discovery\":false,\"patch_eligible\":false}";
    return o.str();
}
}
