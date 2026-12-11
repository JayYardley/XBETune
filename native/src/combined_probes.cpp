#include "xbt/combined_probes.hpp"
#include "xbt/probe_comparison.hpp"
#include "xbt/display_pair.hpp"
#include "xbt/secondary_pair.hpp"
#include <type_traits>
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
    require(r.ledger||r.arena||r.device||r.metrics||r.surface,"No combined recorders selected");
    if(r.metrics)require(r.metrics->original_source==s.source&&r.metrics->mode==DiagnosticMode::metrics&&
        r.metrics->mailbox&&r.metrics->reviewed&&r.metrics->fx_context_reviewed&&
        r.metrics->wrapper_component=="metrics-wrapper"&&r.metrics->state_component=="metrics-state"&&
        r.metrics->payload_component=="metrics-payload","Combined metrics review or component names differ");
    if(r.ledger)require(r.ledger->source==s.source&&r.ledger->ledger&&r.ledger->mailbox,"Combined ledger mode or source differs");
    if(r.arena)require(r.arena->review.scope==s&&r.arena->mailbox,"Combined arena scope or mode differs");
    if(r.device)require(r.device->symbols.source==s.source&&r.device->mailbox,"Combined device mode or source differs");
    if(r.surface)require(r.surface->symbols.source==s.source,"Combined surface source differs");
}
Payload driver_payload(const ProbeDriverRequest& d){
    require(d.context_reviewed&&d.call_va&&d.target&&d.stride&&d.stride<=120&&d.ticks&&d.ticks<=4096&&d.delay_calls<=60000&&
        nonzero(d.experiment)&&(d.reusable_run?!nonzero(d.run_id):nonzero(d.run_id))&&d.payload_record.size()<=65536&&sha256(d.payload_record)==d.payload_hash,
        "Reviewed driver request required");
    require(!d.file_delivery||d.passive_io_reviewed,"File delivery requires independent passive I/O and FPU context review");
    require(!d.ini_controlled||(d.file_delivery&&!d.enabled),"INI mode requires file delivery and no baked opt-in");
    require(!d.reusable_run||d.ini_controlled,"Reusable mode requires the runtime INI gate");
    auto p=decode_payload(d.payload_record);require(p.entry_name==(d.reusable_run?"xbt_probe_drive_run":d.ini_controlled?"xbt_probe_drive_ini":d.file_delivery?"xbt_probe_drive_file":"xbt_probe_drive"),"Unexpected driver payload");return p;
}
void analyze_gate(const Analysis& a){
    require(!a.cancelled&&!a.budget_exhausted&&!a.ambiguous,"Combined analysis incomplete");
    for(auto& i:a.issues)require(i.kind==IssueKind::unresolved_transfer,"Combined decode issue");
}
using InsMap=std::map<std::uint32_t,Instruction>;
using RefSet=std::set<std::tuple<std::uint32_t,std::uint32_t,RefKind>>;
RefSet refs(const Analysis& a){RefSet r;for(auto& v:a.references)r.emplace(v.from,v.to,v.kind);return r;}
void word(Bytes& b,std::uint32_t n){for(unsigned i=0;i<4;++i)b.push_back(static_cast<std::uint8_t>(n>>(8*i)));}
const LocatedComponent& driver_component(const WorkspaceReceipt& r,const Xbe& x,const char* name,Role role,std::size_t n){
    auto i=std::find_if(r.components.begin(),r.components.end(),[&](auto& v){return v.placement.part.name==name;});
    require(i!=r.components.end()&&i->placement.part.role==role&&i->placement.part.bytes>=n&&i->va%4==0,"Missing driver component");
    auto b=x.read(i->va,n);require(b&&!nonzero(*b),"Driver storage not empty");return *i;
}
std::uint32_t rel32(std::uint32_t site,std::uint32_t target){
    auto d=std::int64_t(target)-std::int64_t(site)-5;
    require(d>=INT32_MIN&&d<=INT32_MAX,"Driver transfer outside rel32");return static_cast<std::uint32_t>(d);
}
Bytes call(std::uint32_t site,std::uint32_t target){Bytes b{0xe8};word(b,rel32(site,target));return b;}
std::pair<Transaction,ProbeDriverLocation> install_driver(const Xbe& x,const Xbe& original,const WorkspaceReceipt& r,
        const ProbeDriverRequest& d,const MemoryScope& scope,std::span<const ProbeLocation> locations,const Limits& limits,std::stop_token stop){
    auto p=driver_payload(d);auto a=analyze(original,limits,stop);analyze_gate(a);
    auto ins=a.instruction(d.call_va);auto old=x.read(d.call_va,5);auto section=original.section(d.call_va);
    require(ins&&ins->size==5&&ins->flow==Flow::call&&ins->target==d.target&&old&&eq(*old,call(d.call_va,d.target))&&
        section&&section->executable()&&section->preloaded()&&a.instruction(d.target)&&d.call_va!=original.entry()&&d.call_va!=d.target,
        "Driver original hook differs");
    for(std::uint32_t i=0;i<5;++i)require(a.incoming(d.call_va+i).empty(),"Alternate driver hook reference");
    auto source=original.bytes();
    auto fixed=u32(source,0x110);
    require(fixed==0x178||fixed==0x180||fixed==0x184,"Unsupported driver literal scan header");
    for(std::size_t i=0;i+4<=source.size();++i){
        if((i&0xffff)==0)check(stop);
        if(i>=0x104&&i+4<=fixed&&i%4)continue;
        auto v=u32(source,i);require(v<d.call_va||std::uint64_t(v)-d.call_va>=5,"Original literal aliases driver hook");
    }
    auto& payload=driver_component(r,x,"driver-payload",Role::code,p.code.size());
    auto blob=d.ini_controlled?probe_logging_descriptor(scope,d.ini_name):Bytes{};
    auto& config=driver_component(r,x,"driver-config",Role::code,512+blob.size());
    auto& wrapper=driver_component(r,x,"driver-wrapper",Role::code,128);
    auto& state=driver_component(r,x,"driver-state",Role::data,1024);
    auto& output=driver_component(r,x,"driver-output",Role::data,6100);
    auto relocated=relocate_payload(p,payload.va);
    std::uint32_t delivery=0;std::array<std::uint32_t,5> slots{};std::array<std::uint32_t,3> ini_slots{};
    if(d.file_delivery){
        delivery=driver_component(r,x,"driver-delivery",Role::data,d.reusable_run?532:d.ini_controlled?32:16).va;
        constexpr std::array<std::uint32_t,5> ordinals{190,236,198,187,103};
        for(std::size_t i=0;i<ordinals.size();++i){
            for(auto imp:original.imports())if(imp.ordinal==ordinals[i]){
                auto sec=original.section(imp.slot);auto raw=original.read(imp.slot,4);
                require(!slots[i]&&sec&&sec->preloaded()&&raw&&u32(*raw,0)==(0x80000000u|imp.ordinal),"Ambiguous or invalid delivery import");
                slots[i]=imp.slot;
            }
            require(slots[i]!=0,"Missing original file delivery import");
        }
    }
    if(d.ini_controlled){
        constexpr std::array<std::uint32_t,3> ordinals{326,202,219};
        for(std::size_t i=0;i<ordinals.size();++i){
            for(auto imp:original.imports())if(imp.ordinal==ordinals[i]){
                auto sec=original.section(imp.slot);auto raw=original.read(imp.slot,4);
                require(!ini_slots[i]&&sec&&sec->preloaded()&&raw&&u32(*raw,0)==(0x80000000u|imp.ordinal),"Ambiguous or invalid INI import");
                ini_slots[i]=imp.slot;
            }
            require(ini_slots[i]!=0,"Missing original INI import");
        }
    }
    Bytes cfg;for(auto v:{(d.enabled||d.ini_controlled)?1u:0u,d.stride,d.ticks|(d.delay_calls<<16),static_cast<std::uint32_t>(locations.size())})word(cfg,v);
    cfg.insert(cfg.end(),d.experiment.begin(),d.experiment.end());cfg.insert(cfg.end(),d.run_id.begin(),d.run_id.end());
    for(auto& loc:locations)for(auto v:{static_cast<std::uint32_t>(loc.spec.kind),loc.spec.site,loc.spec.capacity,loc.mailbox_words|(loc.retained?0x80000000u:0u),loc.mailbox_va})word(cfg,v);
    require(cfg.size()<=500,"Driver descriptor extent exceeds ABI");cfg.resize(512);if(d.ini_controlled)cfg.insert(cfg.end(),blob.begin(),blob.end());else cfg.resize(500);
    // Integer-only reviewed payload. Preserve registers, flags, direction
    // flag and original return/argument frame by tail-jumping original.
    Bytes body{0x9c,0x60,0xfc};
    if(delivery){
        // Full FX context around potentially FP-using kernel calls.
        // 512-byte aligned FXSAVE; 12-byte pad + 36 bytes of arguments.
        body.insert(body.end(),{0x89,0xe5,0x83,0xe4,0xf0,0x81,0xec,0,2,0,0,0x0f,0xae,0x04,0x24,0x83,0xec,static_cast<std::uint8_t>(d.ini_controlled?8:12)});
        if(d.ini_controlled){
            body.push_back(0x68);word(body,static_cast<std::uint32_t>(blob.size()));
            body.push_back(0x68);word(body,config.va+512);
            for(auto i=ini_slots.rbegin();i!=ini_slots.rend();++i){body.insert(body.end(),{0xff,0x35});word(body,*i);}
        }
        for(auto i=slots.rbegin();i!=slots.rend();++i){body.insert(body.end(),{0xff,0x35});word(body,*i);}
        body.push_back(0x68);word(body,delivery);
    }
    body.push_back(0x68);word(body,output.va);body.push_back(0x68);word(body,config.va);
    body.push_back(0x68);word(body,state.va);
    auto site=wrapper.va+static_cast<std::uint32_t>(body.size());auto cb=call(site,relocated.entry);
    body.insert(body.end(),cb.begin(),cb.end());
    if(delivery)body.insert(body.end(),{0x83,0xc4,static_cast<std::uint8_t>(d.ini_controlled?64:48),0x0f,0xae,0x0c,0x24,0x89,0xec});
    else body.insert(body.end(),{0x83,0xc4,12});
    body.insert(body.end(),{0x61,0x9d});
    require(body.size()+5<=128,"Driver wrapper exceeds reservation");
    site=wrapper.va+static_cast<std::uint32_t>(body.size());body.push_back(0xe9);word(body,rel32(site,d.target));
    std::vector<Recipe> rows{
        {"driver-payload",payload.va,Bytes(relocated.code.size()),std::move(relocated.code),"driver",{},{}},
        {"driver-config",config.va,Bytes(cfg.size()),std::move(cfg),"driver",{},{}},
        {"driver-wrapper",wrapper.va,Bytes(body.size()),body,"driver",{},{}},
        {"driver-call",d.call_va,Bytes(old->begin(),old->end()),call(d.call_va,wrapper.va),"driver",{},{}}
    };
    auto tx=detail::apply_transaction(x,x.hash(),rows,true,stop);Xbe y(tx.image);auto after=analyze(y,limits,stop);analyze_gate(after);
    auto tail=after.instruction(site),redirect=after.instruction(d.call_va);
    require(tail&&tail->flow==Flow::jump&&tail->target==d.target&&redirect&&redirect->target==wrapper.va&&
        after.instruction(relocated.entry)&&eq(restore(y.bytes(),tx),x.bytes()),"Driver candidate topology differs");
    return {std::move(tx),{wrapper.va,state.va,output.va,config.va,relocated.entry,delivery}};
}

struct SharedGraphicsInstall{
    Transaction transaction;
    std::vector<ProbeLocation> locations;
    std::size_t hook_count{};
};
// Only the independently generated lifecycle guard tail may be
// retargeted. Both installers still run against the untouched workspace.
SharedGraphicsInstall install_shared_graphics(const Xbe& x,View receipt,const DeviceRecordRequest& device,
        const SurfaceRecordRequest& surface,const Limits& limits,std::stop_token stop){
    check(stop);
    auto dv=install_device_recorder(x,receipt,device,limits,stop);
    auto sv=install_surface_recorder(x,receipt,surface,limits,stop);
    auto& ds=device.symbols;auto& ss=surface.symbols;
    require(ds.source==ss.source&&ds.helper==ss.helper&&ds.symbols.size()==ss.symbols.size(),"Shared graphics symbol inventory differs");
    for(std::size_t i=0;i<ds.symbols.size();++i){
        auto& a=ds.symbols[i];auto& b=ss.symbols[i];
        require(a.va==b.va&&a.build==b.build&&a.library==b.library&&a.name==b.name,"Shared graphics symbol differs");
    }
    Xbe dimage(dv.transaction.image),simage(sv.transaction.image);
    auto base=analyze(x,limits,stop),da=analyze(dimage,limits,stop),sa=analyze(simage,limits,stop);
    analyze_gate(base);analyze_gate(da);analyze_gate(sa);
    std::map<std::uint32_t,const DeviceHook*> shared;
    std::map<std::uint32_t,std::pair<std::uint32_t,std::uint32_t>> tails; // tail VA -> old/new target
    for(auto& d:dv.hooks){
        auto s=std::find_if(sv.hooks.begin(),sv.hooks.end(),[&](auto& h){return h.site.call_va==d.call_va;});
        require(s!=sv.hooks.end()&&(s->site.kind==SurfaceHookKind::boundary||s->site.kind==SurfaceHookKind::initial_device)&&
            s->site.target==d.target&&s->code.size()>=5&&s->code[s->code.size()-5]==0xe9,
            "Device request lacks exact surface lifecycle guard");
        auto tail=s->wrapper_va+static_cast<std::uint32_t>(s->code.size())-5;
        auto ins=sa.instruction(tail);
        require(ins&&ins->flow==Flow::jump&&ins->size==5&&ins->target==d.target&&
            da.instruction(d.wrapper_va)&&shared.emplace(d.call_va,&d).second&&
            tails.emplace(tail,std::pair{d.target,d.wrapper_va}).second,"Shared graphics guard tail differs");
    }
    require(!shared.empty(),"No reviewed shared device hooks");
    std::set<std::size_t> digests;for(auto& s:x.sections())digests.insert(s.header+36);
    std::vector<Recipe> rows;
    std::set<std::uint32_t> skipped,retargeted;
    auto take=[&](const Transaction& tx,bool from_device){
        require(tx.source==x.hash()&&eq(restore(tx.image,tx),x.bytes()),"Shared graphics transaction lineage differs");
        for(auto& row:tx.journal){
            check(stop);
            if(digests.contains(row.offset)){require(row.before.size()==20,"Shared graphics digest extent differs");continue;}
            auto va=x.address(row.offset,row.before.size());
            require(va&&row.before.size()==row.after.size(),"Shared graphics journal mapping differs");
            auto replacement=row.after;
            if(from_device&&shared.contains(*va)){
                auto d=shared.at(*va);
                require(row.before.size()==5&&eq(row.after,d->redirect)&&skipped.insert(*va).second,"Shared device redirect differs");
                continue;
            }
            if(!from_device){
                auto tail=tails.lower_bound(*va);
                if(tail!=tails.end()&&std::uint64_t(tail->first)<std::uint64_t(*va)+replacement.size()){
                    auto offset=static_cast<std::size_t>(tail->first-*va);
                    require(offset+5==replacement.size()&&replacement[offset]==0xe9&&
                        u32(replacement,offset+1)==rel32(tail->first,tail->second.first)&&retargeted.insert(tail->first).second,
                        "Unexpected shared guard journal span");
                    auto disp=rel32(tail->first,tail->second.second);
                    for(unsigned i=0;i<4;++i)replacement[offset+1+i]=static_cast<std::uint8_t>(disp>>(8*i));
                }
            }
            rows.push_back({"graphics-shared-"+std::to_string(rows.size()),*va,row.before,std::move(replacement),"graphics-shared",{},{}});
        }
    };
    take(dv.transaction,true);take(sv.transaction,false);
    require(skipped.size()==shared.size()&&retargeted.size()==tails.size(),"Shared graphics bridge incomplete");
    auto tx=detail::apply_transaction(x,x.hash(),rows,true,stop);
    Xbe y(tx.image);auto actual=analyze(y,limits,stop);analyze_gate(actual);
    // Exact independently analyzed instruction/reference union, except
    // for the omitted device redirect and the one authorized tail edge.
    InsMap expected;for(auto& i:base.instructions)expected.emplace(i.va,i);
    std::set<std::uint32_t> edited;
    auto merge=[&](const Analysis& a,bool device_side){
        for(auto& i:a.instructions){
            auto old=base.instruction(i.va);
            if(old&&i==*old)continue;
            if(device_side&&shared.contains(i.va))continue;
            require(edited.insert(i.va).second,"Unexpected shared graphics instruction conflict");
            auto v=i;
            if(!device_side&&tails.contains(i.va))v.target=tails.at(i.va).second;
            expected[i.va]=v;
        }
        for(auto& i:base.instructions)require(a.instruction(i.va),"Shared graphics lost original instruction");
    };
    merge(da,true);merge(sa,false);
    auto base_refs=refs(base),expected_refs=base_refs;
    auto merge_refs=[&](const Analysis& a,bool device_side){
        auto rr=refs(a);
        for(auto& v:base_refs)if(!rr.contains(v)&&!(device_side&&shared.contains(std::get<0>(v))))expected_refs.erase(v);
        for(auto v:rr)if(!base_refs.contains(v)&&!(device_side&&shared.contains(std::get<0>(v)))){
            if(!device_side&&tails.contains(std::get<0>(v))){
                auto edge=tails.at(std::get<0>(v));
                require(std::get<1>(v)==edge.first&&std::get<2>(v)==RefKind::branch,"Unexpected shared guard reference");
                std::get<1>(v)=edge.second;
            }
            expected_refs.insert(v);
        }
    };
    merge_refs(da,true);merge_refs(sa,false);
    require(actual.instructions.size()==expected.size()&&refs(actual)==expected_refs,"Shared graphics topology differs");
    for(auto& i:actual.instructions){auto it=expected.find(i.va);require(it!=expected.end()&&it->second==i,"Shared graphics instruction differs");}
    require(eq(restore(y.bytes(),tx),x.bytes()),"Shared graphics rollback differs");
    SharedGraphicsInstall out;out.hook_count=sv.hooks.size();out.transaction=std::move(tx);
    for(auto& d:dv.hooks)out.locations.push_back({{ProbeKind::device,d.call_va,0},d.state_va,d.mailbox_va,25,device.retained});
    out.locations.push_back({{ProbeKind::surface,0,0},sv.state_va,sv.mailbox_va,261});
    check(stop);return out;
}
Bytes manifest(const CombinedProbeInstall& r,const CombinedProbeRequest& req,View receipt,View journal){
    Bytes b{'X','B','T','C','O','M','B',static_cast<std::uint8_t>(req.driver?(req.driver->reusable_run?5:req.driver->ini_controlled?4:req.driver->file_delivery?3:2):1)};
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
    if(req.driver){
        auto& d=*req.driver;auto& l=*r.driver;
        for(auto& v:{d.payload_hash,d.experiment,d.run_id})b.insert(b.end(),v.begin(),v.end());
        for(auto v:{d.call_va,d.target,d.stride,d.ticks,d.enabled?1u:0u,l.wrapper_va,l.state_va,l.output_va,l.config_va,l.entry_va})word(b,v);
        if(d.file_delivery)word(b,l.delivery_va);
        if(d.ini_controlled){auto hash=sha256(probe_logging_descriptor(req.scope,d.ini_name));b.insert(b.end(),hash.begin(),hash.end());}
    }
    if(req.device&&req.surface)b.insert(b.end(),{'S','H','R',1});
    if(req.surface){b.insert(b.end(),{'S','U','R',1});auto id=surface_request_identity(*req.surface);b.insert(b.end(),id.begin(),id.end());}
    if(req.device&&req.device->retained)b.insert(b.end(),{'R','E','T',1});
    if(req.driver&&req.driver->delay_calls){b.insert(b.end(),{'D','L','Y',1});word(b,req.driver->delay_calls);}
    if(req.metrics){
        auto& m=*req.metrics;b.insert(b.end(),{'M','E','T',1});
        b.insert(b.end(),m.expected_record_hash.begin(),m.expected_record_hash.end());
        word(b,m.original_target);word(b,static_cast<std::uint32_t>(m.calls.size()));
        for(auto va:m.calls)word(b,va);
    }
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
    check(stop);return {r.original,r.transaction.candidate,sha256(m),std::move(r.locations),r.hook_count,r.driver};
}
}
std::string probe_delivery_filename(const Sha256& run_id){
    require(nonzero(run_id),"Invalid report run ID");
    auto name=hex(View(run_id).first(16));for(auto& ch:name)if(ch>='a'&&ch<='f')ch=static_cast<char>(ch-32);
    return "XBT-"+name+".XBR";
}
std::string probe_logging_section(const MemoryScope& scope){
    constexpr std::string_view digits="0123456789ABCDEF";std::string section="runtime:";
    require(!scope.relative_xbe.empty()&&scope.relative_xbe.size()<=1024&&nonzero(scope.source),"Invalid INI scope");
    for(unsigned char ch:scope.relative_xbe){
        require(ch>=32&&ch<=126&&ch!=':'&&ch!=92&&ch!='<'&&ch!='>'&&ch!='"'&&ch!='|'&&ch!='?'&&ch!='*'&&!(ch>='A'&&ch<='Z'),"Unsupported INI path");
        if((ch>='a'&&ch<='z')||(ch>='0'&&ch<='9')||ch=='/'||ch=='.'||ch=='_'||ch=='-'||ch=='~')section+=static_cast<char>(ch);
        else{section+='%';section+=digits[ch>>4];section+=digits[ch&15];}
    }
    section+=":"+hex(scope.source)+":probe-logging";
    require(section.size()<=2048,"INI section exceeds limit");return section;
}
Bytes probe_logging_descriptor(const MemoryScope& scope,std::string_view name){
    bool valid=name=="xbetune.ini";
    if(name.size()>=13&&name.size()<=16&&name.starts_with("xbetune-")&&name.ends_with(".ini")){
        auto n=name.substr(8,name.size()-12);valid=n.front()>='1'&&n.front()<='9'&&std::all_of(n.begin(),n.end(),[](char ch){return ch>='0'&&ch<='9';});
    }
    require(valid,"Invalid probe INI name");
    auto section=probe_logging_section(scope);std::string path=scope.relative_xbe,relative;
    std::size_t start=0;while(start<path.size()){
        auto end=path.find('/',start);if(end==std::string::npos)end=path.size();
        auto part=std::string_view(path).substr(start,end-start);require(!part.empty()&&part!="."&&part!="..","Invalid probe INI relative path");start=end+1;
    }
    require(path.ends_with(".xbe"),"Expected XBE path");
    for(auto& ch:path)if(ch=='/'){ch=92;relative+="..\\";}
    relative+=name;require(relative.size()<=1024,"Relative INI path exceeds limit");
    Bytes b{'X','B','T','C',1,0};for(auto n:{path.size(),relative.size(),section.size()}){
        b.push_back(static_cast<std::uint8_t>(n));b.push_back(static_cast<std::uint8_t>(n>>8));
    }
    for(auto& s:{path,relative,section}){b.insert(b.end(),s.begin(),s.end());b.push_back(0);}
    require(b.size()<=4096,"INI descriptor exceeds limit");return b;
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
    if(req.metrics){
        auto& m=*req.metrics;require(m.payload_record.size()<=65536&&sha256(m.payload_record)==m.expected_record_hash,"Metrics payload hash differs");
        auto p=decode_payload(m.payload_record);require(p.entry_name=="xbt_metrics_tick_publish","Unexpected metrics payload");
        add({{"metrics-payload",Role::code,static_cast<std::uint32_t>(p.code.size())},{"metrics-wrapper",Role::code,128},{"metrics-state",Role::data,420}});
    }
    if(req.ledger)add(lifetime_record_components(*req.ledger));
    if(req.arena)add(arena_highwater_components(*req.arena));
    if(req.device)add(device_record_components(*req.device));
    if(req.surface)add(surface_record_components(*req.surface));
    if(req.driver){auto p=driver_payload(*req.driver);add({{"driver-payload",Role::code,static_cast<std::uint32_t>(p.code.size())},{"driver-config",Role::code,static_cast<std::uint32_t>(512+(req.driver->ini_controlled?probe_logging_descriptor(req.scope,req.driver->ini_name).size():0))},{"driver-wrapper",Role::code,128},{"driver-state",Role::data,1024},{"driver-output",Role::data,6100}});if(req.driver->file_delivery)add({{"driver-delivery",Role::data,req.driver->reusable_run?532u:req.driver->ini_controlled?32u:16u}});}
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
    if(req.metrics){
        auto v=install_diagnostic(x,receipt,*req.metrics,limits,stop);
        out.locations.push_back({{ProbeKind::metrics,0,0},v.state_va,v.mailbox_va,55});
        out.hook_count+=v.calls.size();add(std::move(v.transaction));
    }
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
    if(req.device&&req.surface){
        auto v=install_shared_graphics(x,receipt,*req.device,*req.surface,limits,stop);
        out.locations.insert(out.locations.end(),v.locations.begin(),v.locations.end());
        out.hook_count+=v.hook_count;add(std::move(v.transaction));
    }else if(req.device){
        auto v=install_device_recorder(x,receipt,*req.device,limits,stop);
        for(auto& h:v.hooks)out.locations.push_back({{ProbeKind::device,h.call_va,0},h.state_va,h.mailbox_va,25,req.device->retained});
        out.hook_count+=v.hooks.size();add(std::move(v.transaction));
    }
    if(req.surface&&!req.device){
        auto v=install_surface_recorder(x,receipt,*req.surface,limits,stop);
        out.locations.push_back({{ProbeKind::surface,0,0},v.state_va,v.mailbox_va,261});
        out.hook_count+=v.hooks.size();add(std::move(v.transaction));
    }
    require(!out.locations.empty()&&out.locations.size()<=19,"Invalid combined location count");
    std::size_t report_bytes=92;
    for(auto& p:out.locations)report_bytes+=24+(p.mailbox_words-5)*4;
    require(report_bytes<=6100,"Combined report exceeds fixed runtime buffer");
    for(auto& p:out.locations){
        auto s=x.section(p.mailbox_va);auto data=x.read(p.mailbox_va,p.mailbox_words*4);
        require(p.mailbox_va%4==0&&s&&!s->executable()&&(s->flags&1)&&s->preloaded()&&data&&
            std::all_of(data->begin(),data->end(),[](auto v){return v==0;}),"Combined mailbox mapping differs");
    }
    if(req.driver){
        auto [tx,location]=install_driver(x,original,r,*req.driver,req.scope,out.locations,limits,stop);
        out.driver=location;++out.hook_count;add(std::move(tx));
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
    if(req.driver)require(!req.driver->reusable_run&&run==req.driver->run_id,"Use prepared-run contract for reusable driver");
    auto contract=make_probe_contract(original,candidate,ini,hardware,req.scope.relative_xbe,req.driver?req.driver->experiment:v.experiment,run,specs);
    require(contract.scope==req.scope,"Combined report scope differs");check(stop);return contract;
}
ProbeReport retrieve_combined_report(const fs::path& root,const fs::path& package,const CombinedProbeRequest& req,
        const Xbe& original,View ini,View hardware,const Limits& limits,std::stop_token stop){
    check(stop);
    require(req.driver&&req.driver->file_delivery,"Combined package does not produce offline files");
    auto contract=combined_report_contract(package,req,original,ini,hardware,req.driver->run_id,limits,stop);
    require(!fs::is_symlink(root)&&fs::is_directory(root),"Expected accessible Xbox report folder");
    auto raw=read(root/probe_delivery_filename(contract.run_id),6100);
    auto report=decode_probe_report(raw,contract);
    require(report.mailbox_report&&report.sequence==1,"Expected one-shot mailbox report");check(stop);return report;
}
PreparedProbeRun prepare_combined_run(const fs::path& package,const CombinedProbeRequest& req,
        const Xbe& original,View base_ini,View hardware,const Sha256& run,const Limits& limits,std::stop_token stop){
    check(stop);
    require(req.driver&&req.driver->reusable_run&&nonzero(View(run).first(16)),"Expected reusable package and fresh run ID");
    require(original.hash()==req.scope.source&&!base_ini.empty()&&base_ini.size()<=256u*1024u&&
        !hardware.empty()&&hardware.size()<=65536&&sha256(base_ini)==req.scope.configuration&&
        sha256(hardware)==req.scope.hardware_profile,"Reusable base artifacts differ");
    auto verified=verify_combined_probes(package,req,limits,stop);
    Xbe candidate(read(package/"default.xbe",image_cap));
    require(candidate.hash()==verified.candidate&&verified.original==original.hash(),"Reusable candidate differs");
    auto section="["+probe_logging_section(req.scope)+"]";
    // Preserve exact original bytes and refuse an existing logging section.
    // Validate the same ASCII/CRLF/line bounds as the guest scanner.
    std::string base(base_ini.begin(),base_ini.end());std::size_t start=0;
    while(start<base.size()){
        auto end=base.find('\n',start);if(end==std::string::npos)end=base.size();
        auto line=std::string_view(base).substr(start,end-start);
        require(line.size()<=4096,"Base INI line too long");
        for(std::size_t i=0;i<line.size();++i){
            unsigned char ch=static_cast<unsigned char>(line[i]);
            require(ch>=32&&ch<=126||ch=='\t'||(ch=='\r'&&i+1==line.size()&&end<base.size()),"Base INI encoding differs");
        }
        auto a=line.find_first_not_of(" \t\r"),b=line.find_last_not_of(" \t\r");
        if(a!=std::string_view::npos){
            line=line.substr(a,b-a+1);
            if(line.front()=='[')require(line.size()>=3&&line.back()==']'&&line!=section,"Existing or malformed logging section");
        }
        start=end+1;
    }
    if(base.back()!='\n')base+='\n';
    base+="\n"+section+"\ndiagnostic_logging=1\ndiagnostic_run_id="+hex(run)+"\n";
    require(base.size()<=256u*1024u,"Prepared INI exceeds budget");
    PreparedProbeRun out;out.ini.assign(base.begin(),base.end());
    std::vector<ProbeSpec> specs;for(auto& l:verified.locations)specs.push_back(l.spec);
    out.contract=make_probe_contract(original,candidate,out.ini,hardware,req.scope.relative_xbe,req.driver->experiment,run,specs);
    out.ini_name=req.driver->ini_name;out.report_filename=probe_delivery_filename(run);out.package_manifest=verified.experiment;
    check(stop);return out;
}
ProbeReport retrieve_prepared_run(const fs::path& root,const fs::path& package,const CombinedProbeRequest& req,
        const Xbe& original,View base_ini,View hardware,const Sha256& run,const Limits& limits,std::stop_token stop){
    auto prepared=prepare_combined_run(package,req,original,base_ini,hardware,run,limits,stop);
    require(!fs::is_symlink(root)&&fs::is_directory(root),"Expected accessible Xbox report folder");
    auto report=decode_probe_report(read(root/prepared.report_filename,6100),prepared.contract);
    require(report.mailbox_report&&report.sequence==1,"Expected one-shot reusable report");
    check(stop);return report;
}
CombinedReportHistory import_combined_reports(const ProbeContract& contract,
        std::span<const fs::path> paths,std::stop_token stop){
    require(!paths.empty()&&paths.size()<=128&&!contract.probes.empty()&&contract.probes.size()<=19,"Invalid combined report history extent");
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
namespace {
struct SurfaceChange{
    SecondaryFormatSite original;
    std::uint32_t width{},height{},format{};
};
struct PairPreparation {
    CapacityProbePair pair;
    Bytes image,journal,receipt,combined_manifest,raw_journal,pair_manifest;
};
PairPreparation build_matched_pair(const CombinedProbeRequest& request,const CombinedProbeExport& base,
        const Bytes& image,const Xbe& storage,const WorkspaceReceipt& receipt,const Xbe& original,
        const Transaction& raw,const Sha256& raw_plan,std::uint32_t cut_bytes,
        std::optional<std::pair<std::uint32_t,std::uint32_t>> arena_capacity,
        std::size_t edit_limit,bool display,const Limits& limits,std::stop_token stop,std::span<const SurfaceChange> changes={},bool resize=false){
    Xbe modified(raw.image);
    require(modified.bytes().size()==original.bytes().size(),"Capacity source extent differs");
    // Replay only original executable journal spans into empty storage.
    // Section digests are derived independently at relocated headers.
    std::set<std::size_t> digests;for(auto& sec:original.sections())digests.insert(sec.header+36);
    Bytes bytes(storage.bytes().begin(),storage.bytes().end());
    std::map<std::size_t,const Section*> changed;
    unsigned edits=0;
    Xbe installed_base(image);
    for(auto& row:raw.journal){
        if(digests.contains(row.offset)){require(row.before.size()==20&&row.after.size()==20,"Unexpected raw digest span");continue;}
        auto va=original.address(row.offset,row.before.size());
        require(va&&row.before.size()==row.after.size()&&!row.before.empty(),"Unexpected raw capacity edit");
        auto sec=storage.section(*va);auto off=storage.offset(*va,row.before.size());
        auto old=storage.read(*va,row.before.size());auto fresh=modified.read(*va,row.after.size());
        // The installed candidate must not already alter a capacity writer.
        require(sec&&sec->executable()&&sec->preloaded()&&off&&old&&fresh&&eq(*old,row.before)&&eq(*fresh,row.after),"Capacity edit differs in storage");
        auto prior=installed_base.read(*va,row.before.size());
        require(prior&&eq(*prior,row.before),"Capacity edit overlaps baseline instrumentation");
        std::copy(row.after.begin(),row.after.end(),bytes.begin()+static_cast<std::ptrdiff_t>(*off));
        changed.emplace(sec->header,sec);++edits;
    }
    require(edits>=1&&edits<=edit_limit,"Unexpected matched experiment edit count");
    for(auto [header,sec]:changed){
        auto digest=section_digest(slice(bytes,sec->raw,sec->rawsize));
        std::copy(digest.begin(),digest.end(),bytes.begin()+static_cast<std::ptrdiff_t>(header+36));
    }
    Xbe trial_storage(std::move(bytes));
    auto trial_req=request;trial_req.scope.source=modified.hash();
    trial_req.metrics->original_source=modified.hash();
    if(trial_req.ledger)trial_req.ledger->source=modified.hash();
    if(trial_req.device)trial_req.device->symbols.source=modified.hash();
    if(trial_req.surface)trial_req.surface->symbols.source=modified.hash();
    if(trial_req.arena){
        auto& a=trial_req.arena->review;a.scope=trial_req.scope;
        if(arena_capacity&&a.root_call==arena_capacity->first)a.capacity_bytes=arena_capacity->second;
    }
    if(!changes.empty()){
        require(trial_req.surface.has_value(),"Secondary experiment requires surface recorder");
        for(auto& edit:changes){
            auto& old=edit.original;
            auto it=std::find_if(trial_req.surface->sites.begin(),trial_req.surface->sites.end(),[&](auto& s){return s.call_va==old.call_va;});
            auto before=surface_cost({old.width,old.height,old.format}),after=surface_cost({edit.width,edit.height,edit.format});
            require(it!=trial_req.surface->sites.end()&&it->kind==SurfaceHookKind::create&&it->target==old.target&&
                it->slot==old.output_slot&&it->width==old.width&&it->height==old.height&&it->format==old.format&&
                before&&after&&it->nominal_bytes==before->bytes&&before->bytes>after->bytes&&after->bytes<=128u*1024u*1024u,
                "Selected secondary recorder differs");
            it->width=edit.width;it->height=edit.height;it->format=edit.format;it->nominal_bytes=static_cast<std::uint32_t>(after->bytes);
        }
        // install_surface_recorder independently rediscovers the entire
        // trial inventory, including all unchanged sites and consumers.
    }
    Bytes exp=resize?Bytes{'X','B','T','S','R','S','R',1}:!changes.empty()?Bytes{'X','B','T','S','F','M','R',1}:display?Bytes{'X','B','T','D','I','S','R',1}:Bytes{'X','B','T','C','A','P','R',1};
    for(auto& hash:{request.driver->experiment,raw_plan,modified.hash(),base.candidate})exp.insert(exp.end(),hash.begin(),hash.end());
    trial_req.driver->experiment=sha256(exp);
    auto parts=combined_probe_components(trial_req);auto plan=plan_workspace(parts,32768);
    auto qualified=qualify_workspace(modified,trial_storage,plan,stop);
    auto trial_receipt=encode_workspace_receipt(qualified);
    require(qualified.code_va==receipt.code_va&&qualified.data_va==receipt.data_va&&qualified.components.size()==receipt.components.size(),
        "Capacity workspace placement differs");
    for(std::size_t i=0;i<qualified.components.size();++i){
        auto& a=qualified.components[i];auto& b=receipt.components[i];
        require(a.va==b.va&&a.raw==b.raw&&a.placement.part.name==b.placement.part.name&&a.placement.part.bytes==b.placement.part.bytes&&
            a.placement.offset==b.placement.offset&&a.placement.part.role==b.placement.part.role,"Capacity workspace layout differs");
    }
    auto installed=install_combined_probes(trial_storage,trial_receipt,trial_req,limits,stop);
    require(installed.driver==base.driver&&installed.hook_count==base.hook_count&&installed.locations.size()==base.locations.size(),"Capacity recorder placement differs");
    for(std::size_t i=0;i<installed.locations.size();++i){
        auto a=installed.locations[i],b=base.locations[i];if(!display)a.spec.capacity=b.spec.capacity;
        require(a==b,"Capacity recorder differs");
    }
    auto j=encode_journal(installed.transaction),m=manifest(installed,trial_req,trial_receipt,j);
    auto raw_j=encode_journal(raw);
    CombinedProbeExport trial{modified.hash(),installed.transaction.candidate,sha256(m),installed.locations,installed.hook_count,installed.driver};
    Bytes pm=resize?Bytes{'X','B','T','R','P','A','I',1}:!changes.empty()?Bytes{'X','B','T','S','P','A','I',1}:display?Bytes{'X','B','T','D','P','A','I',1}:Bytes{'X','B','T','C','P','A','I',1};
    for(auto& hash:{base.experiment,base.candidate,trial.experiment,trial.candidate,modified.hash(),raw_plan,sha256(raw_j)})
        pm.insert(pm.end(),hash.begin(),hash.end());
    word(pm,cut_bytes);
    CapacityProbePair pair{std::move(trial_req),base,trial,modified.hash(),raw_plan,sha256(pm),cut_bytes};
    require(installed.transaction.image.size()<=image_cap&&j.size()<=journal_cap&&trial_receipt.size()<=receipt_cap&&m.size()<=manifest_cap,"Capacity pair exceeds bounds");
    check(stop);return {std::move(pair),std::move(installed.transaction.image),std::move(j),std::move(trial_receipt),std::move(m),std::move(raw_j),std::move(pm)};
}
PairPreparation prepare_capacity_pair(const fs::path& base_dir,const CombinedProbeRequest& request,
        const MemorySession& before,const CapacityProbeReview& review,const Limits& limits,std::stop_token stop){
    check(stop);
    require(request.scope==before.evidence().scope&&request.metrics&&request.driver&&request.driver->reusable_run,
        "Matched capacity pair requires reusable metrics baseline");
    auto base=verify_combined_probes(base_dir,request,limits,stop);
    require(base.candidate==before.baseline(),"Capacity baseline differs");
    auto image=read(base_dir/"default.xbe",image_cap),journal=read(base_dir/"combined.xbtj",journal_cap);
    require(sha256(image)==base.candidate,"Baseline changed after verification");
    Xbe storage(restore(image,decode_journal(journal)));
    auto receipt=decode_workspace_receipt(storage,read(base_dir/"workspace.xbtw",receipt_cap));
    Xbe original(restore_workspace(storage,receipt));
    auto raw=std::visit([&](const auto& r)->ArenaCapacityExperiment{
        using T=std::decay_t<decltype(r)>;
        if constexpr(std::is_same_v<T,PoolReview>){
            auto v=generate_pool_experiment(original,before,r,limits,stop);
            return {std::move(v.transaction),v.plan,v.cut_bytes,v.new_capacity};
        }else return generate_arena_capacity_experiment(original,before,r,limits,stop);
    },review);
    std::optional<std::pair<std::uint32_t,std::uint32_t>> arena_capacity;
    if(std::holds_alternative<ArenaDependencyReview>(review))
        arena_capacity=std::pair{std::get<ArenaDependencyReview>(review).arena.root_call,raw.new_capacity};
    return build_matched_pair(request,base,image,storage,receipt,original,raw.transaction,raw.plan,raw.cut_bytes,arena_capacity,2,false,limits,stop);
}
struct DisplayPreparation {PairPreparation matched;std::uint64_t saving;};
DisplayPreparation prepare_display_pair(const fs::path& base_dir,const CombinedProbeRequest& request,
        const DisplayReductionReview& review,const Limits& limits,std::stop_token stop){
    check(stop);
    require(request.scope==review.scope&&request.metrics&&request.driver&&request.driver->reusable_run&&request.device,
        "Matched display pair requires reusable metrics and device baseline");
    auto& scan=request.device->symbols;
    require(scan.source==review.symbols.source&&scan.helper==review.symbols.helper&&scan.symbols.size()==review.symbols.symbols.size(),
        "Display baseline symbol identity differs");
    for(std::size_t i=0;i<scan.symbols.size();++i){
        auto& a=scan.symbols[i];auto& b=review.symbols.symbols[i];
        require(a.va==b.va&&a.build==b.build&&a.library==b.library&&a.name==b.name,"Display baseline symbol differs");
    }
    auto base=verify_combined_probes(base_dir,request,limits,stop);
    auto image=read(base_dir/"default.xbe",image_cap),journal=read(base_dir/"combined.xbtj",journal_cap);
    require(sha256(image)==base.candidate,"Baseline changed after verification");
    Xbe storage(restore(image,decode_journal(journal)));
    auto receipt=decode_workspace_receipt(storage,read(base_dir/"workspace.xbtw",receipt_cap));
    Xbe original(restore_workspace(storage,receipt));
    auto raw=generate_display_experiment(original,review,limits,stop);
    std::vector<std::uint32_t> sites;
    for(auto& l:base.locations)if(l.spec.kind==ProbeKind::device)sites.push_back(l.spec.site);
    require(sites.size()==raw.sites.size(),"Display recorder inventory differs");
    for(std::size_t i=0;i<sites.size();++i)require(sites[i]==raw.sites[i].call_va,"Display request not recorded");
    auto p=build_matched_pair(request,base,image,storage,receipt,original,raw.transaction,raw.plan,0,std::nullopt,raw.sites.size(),true,limits,stop);
    return {std::move(p),raw.minimum_nominal_saving};
}
DisplayProbePair display_result(DisplayPreparation p){
    auto& a=p.matched.pair;
    return {std::move(a.trial_request),std::move(a.baseline),std::move(a.trial),a.raw_trial,a.capacity_plan,a.pair_id,p.saving};
}
template<class Review> PairPreparation prepare_secondary_pair(const fs::path& base_dir,const CombinedProbeRequest& request,
        const Review& review,const Limits& limits,std::stop_token stop){
    check(stop);
    require(request.scope==review.scope&&request.metrics&&request.driver&&request.driver->reusable_run&&request.surface,
        "Matched secondary pair requires reusable metrics and surface baseline");
    auto& scan=request.surface->symbols;
    require(scan.source==review.symbols.source&&scan.helper==review.symbols.helper&&scan.symbols.size()==review.symbols.symbols.size(),
        "Secondary baseline symbol identity differs");
    for(std::size_t i=0;i<scan.symbols.size();++i){
        auto& a=scan.symbols[i];auto& b=review.symbols.symbols[i];
        require(a.va==b.va&&a.build==b.build&&a.library==b.library&&a.name==b.name,"Secondary baseline symbol differs");
    }
    auto base=verify_combined_probes(base_dir,request,limits,stop);
    auto image=read(base_dir/"default.xbe",image_cap),journal=read(base_dir/"combined.xbtj",journal_cap);
    require(sha256(image)==base.candidate,"Baseline changed after verification");
    Xbe storage(restore(image,decode_journal(journal)));
    auto receipt=decode_workspace_receipt(storage,read(base_dir/"workspace.xbtw",receipt_cap));
    Xbe original(restore_workspace(storage,receipt));
    if constexpr(std::is_same_v<Review,SecondaryResizeReview>){
        auto raw=generate_secondary_resize(original,review,limits,stop);
        std::vector<SurfaceChange> changes{{review.color,raw.width,raw.height,review.color.format}};
        if(review.depth)changes.push_back({*review.depth,raw.width,raw.height,review.depth->format});
        return build_matched_pair(request,base,image,storage,receipt,original,raw.transaction,raw.plan,0,std::nullopt,raw.writers.size(),true,limits,stop,changes,true);
    }else{
        auto raw=generate_secondary_format_experiment(original,review,limits,stop);
        std::vector<SurfaceChange> changes;
        for(auto& e:raw.edits)changes.push_back({e.original,e.original.width,e.original.height,e.new_format});
        return build_matched_pair(request,base,image,storage,receipt,original,raw.transaction,raw.plan,0,std::nullopt,raw.edits.size(),true,limits,stop,changes);
    }
}
SecondaryProbePair secondary_result(PairPreparation p){
    auto& a=p.pair;
    return {std::move(a.trial_request),std::move(a.baseline),std::move(a.trial),a.raw_trial,a.capacity_plan,a.pair_id};
}
void verify_pair_bytes(const fs::path& dir,const PairPreparation& p,bool sealed,bool display=false,bool secondary=false,bool resize=false){
    require(!fs::is_symlink(dir)&&fs::is_directory(dir),"Invalid capacity pair directory");
    require(eq(read(dir/"default.xbe",image_cap),p.image)&&eq(read(dir/"combined.xbtj",journal_cap),p.journal)&&
        eq(read(dir/"workspace.xbtw",receipt_cap),p.receipt)&&eq(read(dir/"combined.xbtg",manifest_cap),p.combined_manifest)&&
        eq(read(dir/(resize?"raw-resize.xbtj":secondary?"raw-secondary.xbtj":display?"raw-display.xbtj":"raw-capacity.xbtj"),journal_cap),p.raw_journal)&&eq(read(dir/(resize?"resize-pair.xbtp":secondary?"secondary-pair.xbtp":display?"display-pair.xbtp":"capacity-pair.xbtp"),512),p.pair_manifest),"Capacity pair bytes differ");
    if(sealed)require(eq(read(dir/"complete.sha256",32),sha256(p.combined_manifest))&&
        eq(read(dir/"pair-complete.sha256",32),p.pair.pair_id),"Capacity pair seal differs");
}
}
CapacityProbePair export_capacity_probe_pair(const fs::path& base,const fs::path& dir,const CombinedProbeRequest& req,
        const MemorySession& before,const CapacityProbeReview& review,const Limits& limits,std::stop_token stop){
    auto p=prepare_capacity_pair(base,req,before,review,limits,stop);
    require(!fs::exists(dir)&&!fs::is_symlink(dir)&&fs::create_directory(dir),"Choose fresh capacity pair directory");
    write(dir/"default.xbe",p.image);write(dir/"combined.xbtj",p.journal);write(dir/"workspace.xbtw",p.receipt);
    write(dir/"combined.xbtg",p.combined_manifest);write(dir/"raw-capacity.xbtj",p.raw_journal);write(dir/"capacity-pair.xbtp",p.pair_manifest);
    verify_pair_bytes(dir,p,false);auto rebuilt=rebuild(dir,p.pair.trial_request,limits,stop,false);
    require(rebuilt.candidate==p.pair.trial.candidate,"Trial reconstruction differs");
    check(stop);write(dir/"complete.sha256",sha256(p.combined_manifest));write(dir/"pair-complete.sha256",p.pair.pair_id);
    verify_pair_bytes(dir,p,true);return p.pair;
}
CapacityProbePair verify_capacity_probe_pair(const fs::path& base,const fs::path& dir,const CombinedProbeRequest& req,
        const MemorySession& before,const CapacityProbeReview& review,const Limits& limits,std::stop_token stop){
    auto p=prepare_capacity_pair(base,req,before,review,limits,stop);
    verify_pair_bytes(dir,p,true);check(stop);return p.pair;
}

DisplayProbePair export_display_probe_pair(const fs::path& base,const fs::path& dir,const CombinedProbeRequest& req,
        const DisplayReductionReview& review,const Limits& limits,std::stop_token stop){
    auto d=prepare_display_pair(base,req,review,limits,stop);auto& p=d.matched;
    require(!fs::exists(dir)&&!fs::is_symlink(dir)&&fs::create_directory(dir),"Choose fresh display pair directory");
    write(dir/"default.xbe",p.image);write(dir/"combined.xbtj",p.journal);write(dir/"workspace.xbtw",p.receipt);
    write(dir/"combined.xbtg",p.combined_manifest);write(dir/"raw-display.xbtj",p.raw_journal);write(dir/"display-pair.xbtp",p.pair_manifest);
    verify_pair_bytes(dir,p,false,true);
    auto rebuilt=rebuild(dir,p.pair.trial_request,limits,stop,false);
    require(rebuilt.candidate==p.pair.trial.candidate,"Display trial reconstruction differs");
    check(stop);write(dir/"complete.sha256",sha256(p.combined_manifest));write(dir/"pair-complete.sha256",p.pair.pair_id);
    verify_pair_bytes(dir,p,true,true);return display_result(std::move(d));
}
DisplayProbePair verify_display_probe_pair(const fs::path& base,const fs::path& dir,const CombinedProbeRequest& req,
        const DisplayReductionReview& review,const Limits& limits,std::stop_token stop){
    auto d=prepare_display_pair(base,req,review,limits,stop);
    verify_pair_bytes(dir,d.matched,true,true);check(stop);return display_result(std::move(d));
}
SecondaryProbePair export_secondary_probe_pair(const fs::path& base,const fs::path& dir,const CombinedProbeRequest& req,
        const SecondaryFormatReview& review,const Limits& limits,std::stop_token stop){
    auto p=prepare_secondary_pair(base,req,review,limits,stop);
    require(!fs::exists(dir)&&!fs::is_symlink(dir)&&fs::create_directory(dir),"Choose fresh secondary pair directory");
    write(dir/"default.xbe",p.image);write(dir/"combined.xbtj",p.journal);write(dir/"workspace.xbtw",p.receipt);
    write(dir/"combined.xbtg",p.combined_manifest);write(dir/"raw-secondary.xbtj",p.raw_journal);write(dir/"secondary-pair.xbtp",p.pair_manifest);
    verify_pair_bytes(dir,p,false,false,true);
    auto rebuilt=rebuild(dir,p.pair.trial_request,limits,stop,false);
    require(rebuilt.candidate==p.pair.trial.candidate,"Secondary trial reconstruction differs");
    check(stop);write(dir/"complete.sha256",sha256(p.combined_manifest));write(dir/"pair-complete.sha256",p.pair.pair_id);
    verify_pair_bytes(dir,p,true,false,true);return secondary_result(std::move(p));
}
SecondaryProbePair verify_secondary_probe_pair(const fs::path& base,const fs::path& dir,const CombinedProbeRequest& req,
        const SecondaryFormatReview& review,const Limits& limits,std::stop_token stop){
    auto p=prepare_secondary_pair(base,req,review,limits,stop);
    verify_pair_bytes(dir,p,true,false,true);check(stop);return secondary_result(std::move(p));
}
SecondaryResizeProbePair export_secondary_resize_pair(const fs::path& base,const fs::path& dir,const CombinedProbeRequest& req,
        const SecondaryResizeReview& review,const Limits& limits,std::stop_token stop){
    auto p=prepare_secondary_pair(base,req,review,limits,stop);
    require(!fs::exists(dir)&&!fs::is_symlink(dir)&&fs::create_directory(dir),"Choose fresh secondary pair directory");
    write(dir/"default.xbe",p.image);write(dir/"combined.xbtj",p.journal);write(dir/"workspace.xbtw",p.receipt);
    write(dir/"combined.xbtg",p.combined_manifest);write(dir/"raw-resize.xbtj",p.raw_journal);write(dir/"resize-pair.xbtp",p.pair_manifest);
    verify_pair_bytes(dir,p,false,false,false,true);
    auto rebuilt=rebuild(dir,p.pair.trial_request,limits,stop,false);
    require(rebuilt.candidate==p.pair.trial.candidate,"Secondary trial reconstruction differs");
    check(stop);write(dir/"complete.sha256",sha256(p.combined_manifest));write(dir/"pair-complete.sha256",p.pair.pair_id);
    verify_pair_bytes(dir,p,true,false,false,true);auto& a=p.pair;return {std::move(a.trial_request),std::move(a.baseline),std::move(a.trial),a.raw_trial,a.capacity_plan,a.pair_id};
}
SecondaryResizeProbePair verify_secondary_resize_pair(const fs::path& base,const fs::path& dir,const CombinedProbeRequest& req,
        const SecondaryResizeReview& review,const Limits& limits,std::stop_token stop){
    auto p=prepare_secondary_pair(base,req,review,limits,stop);
    verify_pair_bytes(dir,p,true,false,false,true);check(stop);auto& a=p.pair;return {std::move(a.trial_request),std::move(a.baseline),std::move(a.trial),a.raw_trial,a.capacity_plan,a.pair_id};
}
}
