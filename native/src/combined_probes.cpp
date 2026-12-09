#include "xbt/combined_probes.hpp"
#include "patch_internal.hpp"
#include <algorithm>
#include <fstream>
#include <map>
#include <set>
#include <tuple>
namespace xbt {
namespace fs=std::filesystem;
namespace {
void require(bool b,const char* why){if(!b)throw Error(why);}
bool eq(View a,View b){return a.size()==b.size()&&std::equal(a.begin(),a.end(),b.begin());}
bool nonzero(View v){return std::any_of(v.begin(),v.end(),[](auto b){return b!=0;});}
void check(std::stop_token s){require(!s.stop_requested(),"Combined probes cancelled");}
void scope_gate(const CombinedProbeRequest& r){
    auto& s=r.scope;
    require(nonzero(s.source)&&nonzero(s.hardware_profile)&&nonzero(s.configuration)&&
        !s.relative_xbe.empty()&&s.relative_xbe.size()<=1024&&s.relative_xbe.ends_with(".xbe"),"Invalid combined scope");
    std::size_t start=0;
    while(start<s.relative_xbe.size()){
        auto end=s.relative_xbe.find('/',start);if(end==std::string::npos)end=s.relative_xbe.size();
        auto part=std::string_view(s.relative_xbe).substr(start,end-start);
        require(!part.empty()&&part!="."&&part!="..","Invalid combined path");
        for(unsigned char c:part)require(c>=32&&c!=127&&c!=':'&&c!=92&&!(c>='A'&&c<='Z'),"Noncanonical combined path");
        start=end+1;
    }
    require(r.ledger||r.arena||r.device,"No combined recorders selected");
    if(r.ledger)require(r.ledger->source==s.source&&r.ledger->ledger&&r.ledger->mailbox,"Combined ledger mode or source differs");
    if(r.arena)require(r.arena->review.scope==s&&r.arena->mailbox,"Combined arena scope or mode differs");
    if(r.device)require(r.device->symbols.source==s.source&&r.device->mailbox,"Combined device mode or source differs");
}
void analyze_gate(const Analysis& a){
    require(!a.cancelled&&!a.budget_exhausted&&!a.ambiguous,"Combined analysis incomplete");
    for(auto& i:a.issues)require(i.kind==IssueKind::unresolved_transfer,"Combined decode issue");
}
using InsMap=std::map<std::uint32_t,Instruction>;
using RefSet=std::set<std::tuple<std::uint32_t,std::uint32_t,RefKind>>;
RefSet refs(const Analysis& a){RefSet r;for(auto& v:a.references)r.emplace(v.from,v.to,v.kind);return r;}
void word(Bytes& b,std::uint32_t n){for(unsigned i=0;i<4;++i)b.push_back(static_cast<std::uint8_t>(n>>(8*i)));}
Bytes manifest(const CombinedProbeInstall& r,const CombinedProbeRequest& req,View receipt,View journal){
    Bytes b{'X','B','T','C','O','M','B',1};
    for(auto& v:{r.original,r.transaction.source,r.transaction.candidate,req.scope.hardware_profile,req.scope.configuration,sha256(receipt),sha256(journal)})
        b.insert(b.end(),v.begin(),v.end());
    for(auto& v:{req.ledger?req.ledger->payload_hash:Sha256{},req.arena?req.arena->payload_hash:Sha256{},req.device?req.device->payload_hash:Sha256{}})
        b.insert(b.end(),v.begin(),v.end());
    if(req.device){
        Bytes symbols;auto& scan=req.device->symbols;
        symbols.insert(symbols.end(),scan.helper.begin(),scan.helper.end());word(symbols,static_cast<std::uint32_t>(scan.symbols.size()));
        for(auto& s:scan.symbols){
            require(s.library.size()<=32&&s.name.size()<=512&&symbols.size()<=8u*1024u*1024u,"Combined symbols exceed budget");
            word(symbols,s.va);word(symbols,s.build);word(symbols,static_cast<std::uint32_t>(s.library.size()));
            symbols.insert(symbols.end(),s.library.begin(),s.library.end());word(symbols,static_cast<std::uint32_t>(s.name.size()));
            symbols.insert(symbols.end(),s.name.begin(),s.name.end());
        }
        auto hash=sha256(symbols);b.insert(b.end(),hash.begin(),hash.end());
    }
    word(b,static_cast<std::uint32_t>(req.scope.relative_xbe.size()));
    b.insert(b.end(),req.scope.relative_xbe.begin(),req.scope.relative_xbe.end());
    word(b,static_cast<std::uint32_t>(r.hook_count));word(b,static_cast<std::uint32_t>(r.locations.size()));
    for(auto& p:r.locations)for(auto v:{static_cast<std::uint32_t>(p.spec.kind),p.spec.site,p.spec.capacity,p.state_va,p.mailbox_va,p.mailbox_words})word(b,v);
    return b;
}
constexpr std::size_t image_cap=32u*1024u*1024u,journal_cap=34u*1024u*1024u,receipt_cap=96u*1024u,manifest_cap=4096;
Bytes read(const fs::path& p,std::size_t cap){
    require(!fs::is_symlink(p)&&fs::is_regular_file(p)&&fs::file_size(p)<=cap,"Missing or oversized combined artifact");
    auto b=load(p);require(b.size()<=cap,"Combined artifact changed");return b;
}
void write(const fs::path& p,View b){
    require(!fs::exists(p)&&!fs::is_symlink(p),"Combined artifact exists");
    std::ofstream f(p,std::ios::binary|std::ios::out);
    require(bool(f)&&bool(f.write(reinterpret_cast<const char*>(b.data()),static_cast<std::streamsize>(b.size()))),"Combined artifact write failed");
    f.close();require(bool(f),"Combined artifact close failed");
}
CombinedProbeExport rebuild(const fs::path& dir,const CombinedProbeRequest& req,const Limits& limits,std::stop_token stop,bool sealed){
    check(stop);require(!fs::is_symlink(dir)&&fs::is_directory(dir),"Invalid combined directory");
    auto m=read(dir/"combined.xbtg",manifest_cap);
    if(sealed)require(eq(read(dir/"complete.sha256",32),sha256(m)),"Incomplete combined package");
    auto image=read(dir/"default.xbe",image_cap),j=read(dir/"combined.xbtj",journal_cap),receipt=read(dir/"workspace.xbtw",receipt_cap);
    Xbe storage(restore(image,decode_journal(j)));
    auto r=install_combined_probes(storage,receipt,req,limits,stop);
    require(eq(r.transaction.image,image)&&eq(encode_journal(r.transaction),j)&&eq(manifest(r,req,receipt,j),m),"Combined reconstruction differs");
    check(stop);return {r.original,r.transaction.candidate,sha256(m),std::move(r.locations),r.hook_count};
}
}
std::vector<Component> combined_probe_components(const CombinedProbeRequest& req){
    scope_gate(req);std::vector<Component> parts;
    std::uint32_t code_used=0;
    auto add=[&](std::vector<Component> p){
        for(auto& item:p){
            if(item.role==Role::code){
                code_used=(code_used+15u)&~15u;
                if(item.name.ends_with("-payload")){
                    const auto padding=(256u-code_used%256u)%256u;
                    if(padding){parts.push_back({item.name+"-alignment",Role::code,padding});code_used+=padding;}
                }
                require(item.bytes<=32768-code_used,"Combined code exceeds workspace");
                code_used+=item.bytes;
            }
            parts.push_back(std::move(item));
        }
    };
    if(req.ledger)add(lifetime_record_components(*req.ledger));
    if(req.arena)add(arena_highwater_components(*req.arena));
    if(req.device)add(device_record_components(*req.device));
    auto plan=plan_workspace(parts,32768);
    for(auto& p:plan.components)if(p.part.role==Role::code&&p.part.name.ends_with("-payload"))
        require(p.offset%payload_alignment==0,"Combined payload alignment differs");
    return parts;
}
CombinedProbeInstall install_combined_probes(const Xbe& x,View receipt,const CombinedProbeRequest& req,
        const Limits& limits,std::stop_token stop){
    check(stop);auto parts=combined_probe_components(req);auto r=decode_workspace_receipt(x,receipt);
    Xbe original(restore_workspace(x,r));require(original.hash()==req.scope.source&&original.bytes().size()<=image_cap,"Combined source differs or exceeds budget");
    auto plan=plan_workspace(parts,32768);
    require(r.components.size()==plan.components.size()&&r.code_bytes==plan.code_bytes&&r.data_bytes==plan.data_bytes,"Combined workspace plan differs");
    for(std::size_t i=0;i<r.components.size();++i){
        auto& a=r.components[i].placement;auto& b=plan.components[i];
        require(a.part.name==b.part.name&&a.part.role==b.part.role&&a.part.bytes==b.part.bytes&&a.offset==b.offset,"Combined component differs");
    }
    auto base=analyze(x,limits,stop);analyze_gate(base);
    InsMap expected;for(auto& i:base.instructions)expected.emplace(i.va,i);
    auto base_refs=refs(base),expected_refs=base_refs;
    std::set<std::uint32_t> edited_instructions;std::vector<Recipe> rows;
    std::set<std::size_t> digests;for(auto& s:x.sections())digests.insert(s.header+36);
    CombinedProbeInstall out;out.original=original.hash();
    // Each independent installer sees the same empty workspace and retains
    // all its original structural guards. Only its internally generated
    // executable changes are composed; derived section digests are rebuilt.
    auto add=[&](Transaction tx){
        check(stop);require(tx.source==x.hash()&&eq(restore(tx.image,tx),x.bytes()),"Combined component lineage differs");
        Xbe candidate(std::move(tx.image));auto a=analyze(candidate,limits,stop);analyze_gate(a);
        std::set<std::uint32_t> local;
        for(auto& i:a.instructions){
            auto old=base.instruction(i.va);
            if(!old||i!=*old){
                require(edited_instructions.insert(i.va).second,"Combined instruction conflict");
                local.insert(i.va);expected[i.va]=i;
            }
        }
        for(auto& i:base.instructions)require(a.instruction(i.va),"Combined component lost original instruction");
        auto current_refs=refs(a);
        for(auto& v:base_refs)if(!current_refs.contains(v)){
            require(local.contains(std::get<0>(v)),"Unrelated combined reference removed");expected_refs.erase(v);
        }
        for(auto& v:current_refs)if(!base_refs.contains(v)){
            require(local.contains(std::get<0>(v)),"Unrelated combined reference introduced");expected_refs.insert(v);
        }
        for(auto& c:tx.journal){
            if(digests.contains(c.offset)){require(c.before.size()==20,"Unexpected digest extent");continue;}
            auto va=x.address(c.offset,c.before.size());
            require(va&&x.section(*va)&&x.section(*va)->executable()&&x.section(*va)->preloaded(),"Unexpected combined non-code mutation");
            rows.push_back({"combined-"+std::to_string(rows.size()),*va,std::move(c.before),std::move(c.after),"combined",{},{}});
        }
    };
    if(req.ledger){
        auto v=install_lifetime_recorder(x,receipt,*req.ledger,limits,stop);
        out.locations.push_back({{ProbeKind::ledger,0,0},v.state_va,v.mailbox_va,1029});
        out.hook_count+=v.wrappers.size();add(std::move(v.transaction));
    }
    if(req.arena){
        auto v=install_arena_highwater(x,receipt,*req.arena,limits,stop);
        out.locations.push_back({{ProbeKind::arena,req.arena->review.root_call,req.arena->review.capacity_bytes},v.state_va,v.mailbox_va,13});
        out.hook_count+=v.stores.size();add(std::move(v.transaction));
    }
    if(req.device){
        auto v=install_device_recorder(x,receipt,*req.device,limits,stop);
        for(auto& h:v.hooks)out.locations.push_back({{ProbeKind::device,h.call_va,0},h.state_va,h.mailbox_va,25});
        out.hook_count+=v.hooks.size();add(std::move(v.transaction));
    }
    require(!out.locations.empty()&&out.locations.size()<=18,"Invalid combined location count");
    for(auto& p:out.locations){
        auto s=x.section(p.mailbox_va);auto data=x.read(p.mailbox_va,p.mailbox_words*4);
        require(p.mailbox_va%4==0&&s&&!s->executable()&&(s->flags&1)&&s->preloaded()&&data&&
            std::all_of(data->begin(),data->end(),[](auto v){return v==0;}),"Combined mailbox mapping differs");
    }
    auto tx=detail::apply_transaction(x,x.hash(),rows,true,stop);Xbe y(tx.image);
    auto a=analyze(y,limits,stop);analyze_gate(a);
    require(a.instructions.size()==expected.size()&&refs(a)==expected_refs,"Combined topology or references differ");
    for(auto& i:a.instructions){auto e=expected.find(i.va);require(e!=expected.end()&&e->second==i,"Combined instruction union differs");}
    require(y.entry()==original.entry()&&y.thunk()==original.thunk()&&y.imports_resolved()&&y.imports().size()==original.imports().size(),"Combined executable identity differs");
    for(std::size_t i=0;i<y.imports().size();++i)require(y.imports()[i].slot==original.imports()[i].slot&&y.imports()[i].ordinal==original.imports()[i].ordinal,"Combined imports differ");
    require(eq(restore(y.bytes(),tx),x.bytes()),"Combined rollback differs");check(stop);
    out.transaction=std::move(tx);return out;
}
CombinedProbeExport export_combined_probes(const fs::path& source,const fs::path& dir,const CombinedProbeRequest& req,
        const AllocationRunner& runner,const Limits& limits,std::stop_token stop){
    check(stop);auto parts=combined_probe_components(req);Xbe original=Xbe::open(source);
    require(original.hash()==req.scope.source&&original.bytes().size()<=image_cap,"Combined source differs or exceeds budget");
    require(!fs::exists(dir)&&!fs::is_symlink(dir),"Choose fresh combined directory");
    auto allocation=allocate_workspace(original,parts,runner,32768,stop);
    auto receipt=encode_workspace_receipt(allocation.receipt);
    auto r=install_combined_probes(Xbe(std::move(allocation.image)),receipt,req,limits,stop);
    auto j=encode_journal(r.transaction),m=manifest(r,req,receipt,j);
    require(r.transaction.image.size()<=image_cap&&j.size()<=journal_cap&&receipt.size()<=receipt_cap&&m.size()<=manifest_cap,"Combined package exceeds budget");
    check(stop);require(fs::create_directory(dir),"Choose fresh combined directory");
    write(dir/"default.xbe",r.transaction.image);write(dir/"combined.xbtj",j);write(dir/"workspace.xbtw",receipt);write(dir/"combined.xbtg",m);
    auto v=rebuild(dir,req,limits,stop,false);
    require(v.candidate==r.transaction.candidate&&Xbe::open(source).hash()==original.hash(),"Combined readback differs");
    check(stop);write(dir/"complete.sha256",sha256(m));return v;
}
CombinedProbeExport verify_combined_probes(const fs::path& dir,const CombinedProbeRequest& req,const Limits& limits,std::stop_token stop){
    return rebuild(dir,req,limits,stop,true);
}
ProbeContract combined_report_contract(const fs::path& dir,const CombinedProbeRequest& req,
        const Xbe& original,View ini,View hardware,const Sha256& run,const Limits& limits,std::stop_token stop){
    check(stop);
    require(original.hash()==req.scope.source&&!ini.empty()&&ini.size()<=256u*1024u&&
        !hardware.empty()&&hardware.size()<=65536&&sha256(ini)==req.scope.configuration&&
        sha256(hardware)==req.scope.hardware_profile,"Combined local artifacts differ");
    auto v=verify_combined_probes(dir,req,limits,stop);
    Xbe candidate(read(dir/"default.xbe",image_cap));
    require(candidate.hash()==v.candidate&&v.original==original.hash(),"Combined report candidate differs");
    std::vector<ProbeSpec> specs;for(auto& p:v.locations)specs.push_back(p.spec);
    auto contract=make_probe_contract(original,candidate,ini,hardware,req.scope.relative_xbe,v.experiment,run,specs);
    require(contract.scope==req.scope,"Combined report scope differs");check(stop);return contract;
}
CombinedReportHistory import_combined_reports(const ProbeContract& contract,
        std::span<const fs::path> paths,std::stop_token stop){
    require(!paths.empty()&&paths.size()<=128&&!contract.probes.empty()&&contract.probes.size()<=18,"Invalid combined report history extent");
    CombinedReportHistory out;out.contract=contract;out.last_generations.resize(contract.probes.size());
    std::uint32_t sequence=0;
    for(auto& path:paths){
        check(stop);auto raw=read(path,6100);auto r=decode_probe_report(raw,contract);
        require(r.mailbox_report&&r.sequence>sequence,"Wrong format or stale combined report sequence");
        sequence=r.sequence;
        for(std::size_t i=0;i<r.observations.size();++i){
            auto& p=r.observations[i];
            if(p.acquisition==ProbeAcquisition::unavailable){++out.unavailable_rows;continue;}
            require(p.acquisition==ProbeAcquisition::publication&&p.generation>out.last_generations[i],"Stale combined report publication");
            out.last_generations[i]=p.generation;
        }
        out.reports.push_back(std::move(r));
    }
    check(stop);return out;
}
}
