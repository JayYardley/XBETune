#include "xbt/patch.hpp"
#include "patch_internal.hpp"
#include <algorithm>
#include <capstone/x86.h>

namespace xbt {
namespace {
// Initial whitelist: unprefixed 32-bit MOV reg,imm32; PUSH imm32/imm8;
// CMP reg32,imm32/imm8; MOV/CMP [EBP+disp8],imm32/imm8 (MOV imm32 only).
// No absolute memory, SIB, prefixes, RET, relative branches, or indirect
// control transfers. Full instruction must match raw encoding and Capstone.
bool allowed(const Instruction& i,View b){
    if(b.empty()||i.flow!=Flow::normal||i.size!=b.size()||
       !i.imm_size||std::size_t(i.imm_offset)+i.imm_size!=b.size())return false;
    auto op=b[0];
    if(i.id==X86_INS_PUSH)return (op==0x68&&b.size()==5&&i.imm_offset==1&&i.imm_size==4)||
                                  (op==0x6a&&b.size()==2&&i.imm_offset==1&&i.imm_size==1);
    if(i.id==X86_INS_MOV&&op>=0xb8&&op<=0xbf)
        return b.size()==5&&i.imm_offset==1&&i.imm_size==4&&op!=0xbc&&op!=0xbd;
    if(i.id==X86_INS_CMP&&op==0x3d)return b.size()==5&&i.imm_offset==1&&i.imm_size==4;
    if(b.size()<3)return false;
    auto modrm=b[1];
    bool reg=(modrm&0xc0)==0xc0;
    bool frame=(modrm&0xc7)==0x45; // [ebp+signed disp8], no SIB
    auto at=frame?3u:2u;
    if(i.imm_offset!=at)return false;
    if(frame&&(i.disp_offset!=2||i.disp_size!=1))return false;
    if(reg&&(i.disp_size||i.disp_offset))return false;
    if(i.id==X86_INS_MOV)return op==0xc7&&frame&&(modrm&0x38)==0&&i.imm_size==4;
    if(i.id==X86_INS_CMP)return (reg||frame)&&(modrm&0x38)==0x38&&
        ((op==0x81&&i.imm_size==4)||(op==0x83&&i.imm_size==1));
    return false;
}
bool points_into_image(const Xbe& x,View b,const Instruction& i){
    if(i.imm_size!=4)return false;
    auto value=u32(b,i.imm_offset);
    // Include zero-filled virtual space and headers, not just backed data.
    return value>=x.base()&&std::uint64_t(value)-x.base()<x.image_size();
}
void gate(const Analysis& a,const Xbe& x){
    if(a.cancelled||a.budget_exhausted||a.ambiguous||a.instructions.empty()||
       a.source!=x.hash())throw Error("Incomplete or ambiguous patch analysis");
    // Only conventional indirect calls through a single known kernel slot
    // may remain unresolved. Other indirect calls/jumps, decode failures and
    // unmapped edges are deliberately held. No claim of hidden alias closure.
    for(auto issue:a.issues){
        if(issue.kind!=IssueKind::unresolved_transfer)throw Error("Unresolved control-flow or decoding issue");
        auto i=a.instruction(issue.va);
        if(!i||i->flow!=Flow::call||i->size!=6)throw Error("Unresolved non-kernel transfer");
        auto b=x.read(i->va,6);
        if(!b||(*b)[0]!=0xff||(*b)[1]!=0x15)throw Error("Unresolved non-kernel transfer");
        auto slot=u32(*b,2);
        if(std::none_of(x.imports().begin(),x.imports().end(),[&](auto v){return v.slot==slot;}))
            throw Error("Unresolved non-kernel call");
    }
}
}
Transaction apply_immediate_experiment(const Xbe& x,const Sha256& source,std::span<const Recipe> rows,
                                       const Limits& limits,std::stop_token stop){
    if(source!=x.hash()||!x.imports_resolved()||rows.empty()||rows.size()>max_recipes)
        throw Error("Invalid executable experiment identity or size");
    auto a=analyze(x,limits,stop);gate(a,x);
    for(auto& r:rows){
        if(stop.stop_requested())throw Error("Patch cancelled");
        auto i=a.instruction(r.va);
        auto s=x.section(r.va);
        if(!i||!s||!s->executable()||!s->preloaded()||r.expected.size()!=i->size||
           r.replacement.size()!=i->size||!a.covers(r.va,i->size)||!allowed(*i,r.expected))
            throw Error("Not a supported complete immediate instruction");
        auto bytes=x.read(r.va,i->size);
        if(!bytes||!std::equal(bytes->begin(),bytes->end(),r.expected.begin()))throw Error("Original instruction differs");
        for(std::size_t j=0;j<i->imm_offset;++j)
            if(r.expected[j]!=r.replacement[j])throw Error("Instruction opcode or operand shape changed");
        if(points_into_image(x,r.expected,*i)||points_into_image(x,r.replacement,*i))
            throw Error("Image pointer immediate is not a scalar experiment");
        for(std::uint32_t j=0;j<i->size;++j)
            for(auto ref:a.incoming(r.va+j))
                if(j!=0||(ref.kind!=RefKind::call&&ref.kind!=RefKind::branch))
                    throw Error("Reference into instruction or address-taken code");
    }
    auto tx=detail::apply_transaction(x,source,rows,true,stop);
    // Reparse and independently decode the actual candidate, then require
    // identical instruction boundaries, control-flow and reference indexes.
    Xbe candidate(tx.image);auto b=analyze(candidate,limits,stop);gate(b,candidate);
    if(a.instructions!=b.instructions||a.references!=b.references||a.functions!=b.functions||a.issues!=b.issues)
        throw Error("Candidate analysis topology differs");
    if(stop.stop_requested())throw Error("Patch cancelled");
    return tx;
}
}
