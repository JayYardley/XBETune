#include "xbt/allocator.hpp"
#include "xbt/payload.hpp"
#include "xbt/diagnostic.hpp"
#include "xbt/presentation.hpp"
#include "xbt/monitor.hpp"
#include "xbt/lifetime_install.hpp"
#include "xbt/arena_highwater.hpp"
#include "xbt/arena_export.hpp"
#include "xbt/pool_pair.hpp"
#include "xbt/device_recorder.hpp"
#include "xbt/device_export.hpp"
#include "xbt/combined_probes.hpp"
#include "xbt/probe_session.hpp"
#include "xbt/probe_comparison.hpp"
#include "xbt/offline_capacity.hpp"
#include "xbt/display_pair.hpp"
#include "xbt/secondary_pair.hpp"
#include <charconv>
#include "fixture.hpp"
#include <algorithm>
#include <fstream>
#include <iostream>
#include <cstdlib>
#include <random>
using namespace xbt;
using namespace xbt::test;
namespace fs=std::filesystem;
namespace {
void require(bool b,const char* why){if(!b)throw Error(why);}
template<class F>void rejects(F f){try{f();}catch(const Error&){return;}throw Error("Expected refusal");}
// Disjoint metadata regions, matching the legacy synthetic real-helper test.
Bytes source(){
    auto b=fixture();auto old=b;
    std::fill(b.begin()+0x178,b.begin()+0x1000,0);
    std::copy_n(old.begin()+0x178,0xb0,b.begin()+0x184);
    std::copy_n(old.begin()+0x280,3*56,b.begin()+0x400);
    std::copy_n(old.begin()+0x400,32,b.begin()+0x540);
    for(unsigned i=0;i<3;++i){
        auto h=0x400+i*56;put(b,h+20,0x10500+i*8);put(b,h+28,0x10600+i*2);put(b,h+32,0x10602+i*2);
        str(b,0x500+i*8,i==0?".text":i==1?".rdata":".data");
    }
    const std::string full="C:\\synthetic\\test.xbe";
    str(b,0x580,full);const std::string shortname="test.xbe";
    for(std::size_t i=0;i<shortname.size();++i)b[0x5c0+2*i]=static_cast<std::uint8_t>(shortname[i]);
    b[0x640]=1;b[0x641]=2;b[0x642]=3;b[0x643]=4;
    for(auto [o,v]:std::array<std::pair<std::size_t,std::uint32_t>,15>{{
        {0x108,0x700},{0x10c,0x5000},{0x110,0x184},{0x118,0x10184},{0x120,0x10400},
        {0x14c,0x10580},{0x150,0x10580+static_cast<std::uint32_t>(full.size()-shortname.size())},
        {0x154,0x105c0},{0x164,0x10540},{0x168,0x10540},{0x16c,0x10550},
        {0x170,0x10640},{0x174,4},{0x178,0x10650},{0x17c,1}}})put(b,o,v);
    put(b,0x180,0x11000);str(b,0x650,"FEATURE");
    return b;
}
Bytes mock(const Xbe& a,Role role,std::uint32_t bytes,std::stop_token){
    Bytes b(a.bytes().begin(),a.bytes().end());auto raw=static_cast<std::uint32_t>(b.size());
    auto count=static_cast<std::uint32_t>(a.sections().size());
    auto table=0x700u+count*0x100u; // place new table only within first mapped page
    // Instead use separate fixed region, relocate existing rows (including pointers).
    table=0x300; // would overlap certificate: use original table at 0x400 and
    // move all names into an unused reserved 0x800 region; libraries stay 0x540.
    table=0x800; // second stage can reuse table, no overlap with metadata.
    auto name_base=0x980u;
    std::vector<std::string> names;
    for(auto& s:a.sections())names.push_back(s.name);
    for(std::size_t i=0;i<a.sections().size();++i){
        auto& s=a.sections()[i];auto h=table+i*56;
        std::copy_n(a.bytes().begin()+static_cast<std::ptrdiff_t>(s.header),56,b.begin()+static_cast<std::ptrdiff_t>(h));
        put(b,h+20,0x10000+name_base+static_cast<std::uint32_t>(i)*8);
        std::fill_n(b.begin()+name_base+static_cast<std::ptrdiff_t>(i)*8,8,0);str(b,name_base+i*8,names[i]);
    }
    auto va=(a.sections().back().va+a.sections().back().vsize+4095u)&~4095u;
    auto h=table+count*56;b.resize(b.size()+bytes);
    std::fill_n(b.begin()+h,56,0);
    put(b,0x108,0x1000);put(b,0x120,0x10800);put(b,0x11c,count+1);put(b,0x10c,va+bytes-a.base());
    put(b,h,7);put(b,h+4,va);put(b,h+8,bytes);put(b,h+12,raw);put(b,h+16,bytes);put(b,h+20,0x10000+name_base+count*8);
    str(b,name_base+count*8,role==Role::code?".xbtcod":".xbtdat");return b;
}
struct Temp{
    fs::path path;
    Temp(){std::random_device r;path=fs::temp_directory_path()/("xbt-allocator-test-"+std::to_string(r())+"-"+std::to_string(r()));require(fs::create_directory(path),"scratch");}
    ~Temp(){std::error_code e;fs::remove_all(path,e);}
};
void write(const fs::path& p,View b){std::ofstream f(p,std::ios::binary);f.write(reinterpret_cast<const char*>(b.data()),static_cast<std::streamsize>(b.size()));require(bool(f),"fixture write");}
// Simulated read-only monitor, driven by actual candidate bytes and live
// state. Answers only the exact protocol commands used by the capture.
struct Guest:MonitorTransport{
    Xbe candidate;
    std::uint32_t state;
    Bytes pending;
    std::size_t pos{};
    bool change_code=false,change_title=false,change_disk=false,torn=false;
    unsigned file_reads=0,path_reads=0,state_reads=0;
    std::uint32_t changed_va=0x11001;
    explicit Guest(Bytes b,std::uint32_t va):candidate(std::move(b)),state(va){reply("201- connected\r\n");}
    void reply(std::string_view s){pending.assign(s.begin(),s.end());pos=0;}
    std::size_t read(std::span<std::uint8_t> b,Deadline,std::stop_token)override{
        auto n=std::min({b.size(),pending.size()-pos,std::size_t(997)});
        std::copy_n(pending.begin()+static_cast<std::ptrdiff_t>(pos),n,b.begin());pos+=n;return n;
    }
    void send(View wire,Deadline,std::stop_token)override{
        require(pos==pending.size(),"unconsumed mock response");
        std::string cmd(wire.begin(),wire.end());
        if(cmd=="xbeinfo running\r\n"){
            ++path_reads;reply(change_title&&path_reads>=5?"202- multi\r\nname=\"E:\\Other\\default.xbe\"\r\n.\r\n":
                "202- multi\r\nname=\"E:\\Games\\Test\\default.xbe\"\r\n.\r\n");return;
        }
        if(cmd=="walkmem\r\n"){reply("202- maps\r\nbase=0x10000 size=0x100000 protect=0x40\r\n.\r\n");return;}
        if(cmd=="getfile name=\"E:\\Games\\Test\\default.xbe\"\r\n"){
            ++file_reads;reply("203- binary\r\n");auto n=static_cast<std::uint32_t>(candidate.bytes().size());
            for(unsigned i=0;i<4;++i)pending.push_back(static_cast<std::uint8_t>(n>>(8*i)));
            pending.insert(pending.end(),candidate.bytes().begin(),candidate.bytes().end());
            if(change_disk&&file_reads==2)pending.back()^=1;
            return;
        }
        constexpr std::string_view prefix="getmem addr=0x",split=" length=0x";
        require(cmd.starts_with(prefix)&&cmd.ends_with("\r\n"),"unexpected mock command");
        auto args=std::string_view(cmd).substr(prefix.size());args.remove_suffix(2);auto sep=args.find(split);
        require(sep!=std::string_view::npos,"missing mock read length");
        auto parse=[](std::string_view v){std::uint32_t n{};auto [p,e]=std::from_chars(v.data(),v.data()+v.size(),n,16);
            require(e==std::errc{}&&p==v.data()+v.size(),"mock hex number");return n;};
        auto va=parse(args.substr(0,sep)),n=parse(args.substr(sep+split.size()));
        auto view=candidate.read(va,n);require(view.has_value(),"mock unmapped read");
        Bytes b(view->begin(),view->end());
        if(va==state&&n==4){++state_reads;b[0]=static_cast<std::uint8_t>(torn?state_reads:42);}
        else if(change_code&&va==changed_va)b[0]^=1;
        reply("202- data\r\n"+hex(b)+"\r\n.\r\n");
    }
};
void diagnostic(){
    auto b=source();
    // NOP; direct call to leaf; NOP; second call to same leaf; RET.
    const Bytes game{0x90,0xe8,0x1a,0,0,0,0x90,0xe8,0x14,0,0,0,0xc3};
    std::copy(game.begin(),game.end(),b.begin()+0x1000);b[0x1020]=0xc3;
    put(b,0x2008,0x80000067); // IRQL ordinal, original terminator follows
    Xbe x(b);
    std::vector<Component> parts{{"wrapper",Role::code,256},{"payload",Role::code,4096},{"metrics",Role::data,200}};
    auto allocation=allocate_workspace(x,parts,mock);Xbe y(allocation.image);
    auto receipt=encode_workspace_receipt(allocation.receipt);
    DiagnosticRequest req;req.original_source=x.hash();req.calls={0x11007,0x11001};req.original_target=0x11020;
    req.wrapper_component="wrapper";req.state_component="metrics";req.reviewed=true;
    const auto head=std::string("XBT-SYMBOLS ")+std::string(symbol_revision)+"\n";
    const auto row=std::string("{\"lib\":\"D3D8\",\"name\":\"D3DDevice_Present_5849\",\"va\":69664,\"build\":5849}\n");
    const auto complete=std::string("XBT-SYMBOLS-COMPLETE\n");
    auto scan=parse_symbol_scan(x.hash(),sha256(Bytes{'h'}),head+row+complete);
    auto leads=discover_presentation(x,scan);
    require(leads.leads.size()==1&&leads.leads[0].target==0x11020&&leads.leads[0].calls.size()==2&&leads.blockers.empty(),"symbol presentation leads");
    rejects([&]{parse_symbol_scan(x.hash(),scan.helper,head+row);});
    rejects([&]{parse_symbol_scan(x.hash(),scan.helper,head+row+complete+"extra\n");});
    auto conflict=scan;conflict.symbols.push_back({0x11020,5849,"D3D8LTCG","D3DDevice_Present__LTCG"});
    require(discover_presentation(x,conflict).leads.empty(),"LTCG conflict");
    conflict=scan;conflict.source[0]^=1;rejects([&]{discover_presentation(x,conflict);});
    auto counter=install_diagnostic(y,receipt,req);Xbe patched(counter.transaction.image);
    require(counter.calls==std::vector<std::uint32_t>({0x11001,0x11007})&&counter.state_bytes==4,"counter hook metadata");
    require(patched.entry()==x.entry()&&patched.read(counter.wrapper_va,14)&&
        (*patched.read(counter.wrapper_va,14))[0]==0x9c,"counter wrapper");
    require(restore(patched.bytes(),counter.transaction)==allocation.image,"counter rollback");
    Temp temp;auto input=temp.path/"source.xbe";write(input,b);
    auto exported=export_diagnostic(input,temp.path/"diagnostic",req,mock);
    auto verified=verify_diagnostic_export(temp.path/"diagnostic");
    require(verified.source==x.hash()&&verified.candidate==exported.candidate&&verified.workspace==exported.workspace,"diagnostic export");
    require(load(input)==b,"export source unchanged");
    auto candidate_file=load(temp.path/"diagnostic"/"default.xbe");
    auto capture=[&](bool code_changed,bool title_changed,bool disk_changed,bool torn){
        auto guest=std::make_unique<Guest>(candidate_file,exported.state_va);
        auto ptr=guest.get();ptr->change_code=code_changed;ptr->change_title=title_changed;ptr->change_disk=disk_changed;ptr->torn=torn;
        Monitor m(std::move(guest));
        auto proof=capture_diagnostic(m,temp.path/"diagnostic",req,"e:\\games\\test\\default.xbe");
        require(ptr->file_reads==2,"both backing disk boundaries");return proof;
    };
    auto proof=capture(false,false,false,false);
    require(proof.coherent&&proof.counter==42&&proof.candidate==exported.candidate,"end-to-end capture");
    require(!capture(false,false,false,true).coherent,"torn capture");
    rejects([&]{capture(true,false,false,false);});
    rejects([&]{capture(false,true,false,false);});
    rejects([&]{capture(false,false,true,false);});
    rejects([&]{export_diagnostic(input,temp.path/"diagnostic",req,mock);});
    auto corrupt=load(temp.path/"diagnostic"/"default.xbe");corrupt.back()^=1;
    write(temp.path/"diagnostic"/"default.xbe",corrupt);
    rejects([&]{verify_diagnostic_export(temp.path/"diagnostic");});
    auto bad=req;bad.reviewed=false;rejects([&]{install_diagnostic(y,receipt,bad);});
    bad=req;bad.original_source[0]^=1;rejects([&]{install_diagnostic(y,receipt,bad);});
    bad=req;bad.calls={0x11002};rejects([&]{install_diagnostic(y,receipt,bad);});
    bad=req;bad.calls={0x11001,0x11001};rejects([&]{install_diagnostic(y,receipt,bad);});
    bad=req;bad.original_target=0x11021;rejects([&]{install_diagnostic(y,receipt,bad);});
    rejects([&]{install_diagnostic(patched,receipt,req);});
    std::stop_source stop;stop.request_stop();rejects([&]{install_diagnostic(y,receipt,req,{},stop.get_token());});
    // ABI-shaped synthetic payload only; the actual bundle is independently
    // linked and tested in the separate payload build job.
    Bytes code{0xc3};Payload p{"xbt_native_metrics_tick",sha256(Bytes{'s'}),sha256(code),code,0,{}};
    req.mode=DiagnosticMode::metrics;req.payload_component="payload";req.payload_record=encode_payload(p);
    req.expected_record_hash=sha256(req.payload_record);req.fx_context_reviewed=true;
    auto m=install_diagnostic(y,receipt,req);require(m.state_bytes==200&&m.payload_entry==m.wrapper_va+256,"metrics hook");
    require(restore(m.transaction.image,m.transaction)==allocation.image,"metrics rollback");
    bad=req;bad.fx_context_reviewed=false;rejects([&]{install_diagnostic(y,receipt,bad);});
    bad=req;bad.expected_record_hash[0]^=1;rejects([&]{install_diagnostic(y,receipt,bad);});
    // Missing existing import cannot trigger automatic thunk extension.
    put(b,0x2008,0);Xbe missing(b);auto z=allocate_workspace(missing,parts,mock);
    req.original_source=missing.hash();rejects([&]{install_diagnostic(Xbe(z.image),encode_workspace_receipt(z.receipt),req);});
    // Literal to an interior byte rejects an otherwise reachable call.
    put(b,0x3300,0x11002);Xbe alias(b);auto aa=allocate_workspace(alias,parts,mock);
    req.original_source=alias.hash();req.mode=DiagnosticMode::counter;req.payload_component.clear();req.payload_record.clear();
    rejects([&]{install_diagnostic(Xbe(aa.image),encode_workspace_receipt(aa.receipt),req);});
    Bytes sample(200);require(coherent_metrics(sample,sample)&&!coherent_metrics(sample,sample)->memory_valid,"empty sample");
    put(sample,0,80);put(sample,8,1);put(sample,24,2);put(sample,36,60);put(sample,52,16);
    put(sample,156,1);put(sample,160,16384);put(sample,164,2048);put(sample,168,1024);put(sample,172,2);
    auto snapshot=coherent_metrics(sample,sample);require(snapshot&&snapshot->memory_valid&&snapshot->calls_per_second==60&&snapshot->free_pages==2048,"metrics decode");
    auto torn=sample;put(torn,0,81);require(!coherent_metrics(sample,torn),"torn record");
    put(torn,4,1);require(!coherent_metrics(torn,torn),"locked record");
    put(sample,168,4096);require(!coherent_metrics(sample,sample),"minimum free invariant");
}
void matched_pool(){
    auto b=source();
    // NOP, PUSH 32 MiB, CALL pool, NOP, CALL presentation, RET.
    const Bytes game{0x90,0x68,0,0,0,2,0xff,0x15,0x0c,0x20,1,0,0x90,0xe8,0x0e,0,0,0,0xc3};
    std::copy(game.begin(),game.end(),b.begin()+0x1000);b[0x1020]=0xc3;
    put(b,0x2008,0x80000067);put(b,0x200c,0x8000000e);
    Xbe x(b);DiagnosticRequest req;req.original_source=x.hash();req.calls={0x1100d};req.original_target=0x11020;
    req.wrapper_component="wrapper";req.state_component="metrics";req.payload_component="payload";
    req.reviewed=req.fx_context_reviewed=true;req.mode=DiagnosticMode::metrics;
    Bytes code{0xc3};Payload p{"xbt_native_metrics_tick",sha256(Bytes{'s'}),sha256(code),code,0,{}};
    req.payload_record=encode_payload(p);req.expected_record_hash=sha256(req.payload_record);
    Temp t;auto input=t.path/"original.xbe";write(input,b);
    auto base=t.path/"baseline",trial=t.path/"trial";
    auto exported=export_diagnostic(input,base,req,mock);
    constexpr std::uint32_t MiB=1024*1024;
    CapacityEvidence e{{x.hash(),sha256(Bytes{'h'}),sha256(Bytes{'c'}),"game/default.xbe"},0x11001,32*MiB,24*MiB,2*MiB,true,true,true};
    const std::vector phases{MemoryPhase::menu,MemoryPhase::gameplay,MemoryPhase::transition,MemoryPhase::movie};
    MemorySession session(e,exported.candidate,phases);auto before=session;
    PoolReview review{x.hash(),0x11001,0x11006,14,true,true};
    auto pair=export_pool_pair(base,trial,session,review,req);
    require(pair.original==x.hash()&&pair.baseline==exported.candidate&&pair.trial!=pair.raw_trial&&
        pair.state_va==exported.state_va&&pair.cut_bytes==minimum_capacity_cut,"matched identities");
    require(verify_pool_pair(base,trial,before,review,req).plan==pair.plan,"pair reconstruction");
    require(begin_pool_pair(session,base,trial,review,req).trial==pair.trial&&
        session.records().back().candidate==pair.trial&&!session.next_cut(),"instrumented pending identity");
    auto wrong=review;wrong.ordinal=15;rejects([&]{verify_pool_pair(base,trial,before,wrong,req);});
    rejects([&]{export_pool_pair(base,trial,before,review,req);});
    auto trial_bytes=load(trial/"default.xbe");
    auto guest=std::make_unique<Guest>(trial_bytes,pair.state_va);
    Monitor m(std::move(guest));
    auto observed=capture_pool_pair(m,true,base,trial,before,review,req,"E:\\Games\\Test\\default.xbe",
        sha256(Bytes{'r'}),MemoryPhase::gameplay,false,false);
    require(observed.raw_proof.source==pair.raw_trial&&observed.observation.capture.source==pair.original&&
        observed.observation.candidate==pair.trial&&observed.pair_plan==pair.plan,"mapped source lineage");
    auto changed=std::make_unique<Guest>(trial_bytes,pair.state_va);changed->change_code=true;
    Monitor bad_monitor(std::move(changed));
    rejects([&]{capture_pool_pair(bad_monitor,true,base,trial,before,review,req,"E:\\Games\\Test\\default.xbe",
        sha256(Bytes{'r'}),MemoryPhase::gameplay,false,false);});
    fs::remove(trial/"complete.sha256");rejects([&]{verify_pool_pair(base,trial,before,review,req);});
    require(load(input)==b,"matched source unchanged");
    // Retail counterpart uses the same capacity writer, separate reviewed
    // driver call, and all existing original file/INI imports.
    auto retail=b;retail[0x1012]=0xe8;put(retail,0x1013,0x11300-0x11012-5);retail[0x1017]=0xc3;retail[0x1300]=0xc3;
    const std::array<std::uint32_t,7> io{190,236,198,187,326,202,219};
    for(std::size_t i=0;i<io.size();++i)put(retail,0x2010+i*4,0x80000000u|io[i]);
    Xbe rx(retail);auto input2=t.path/"retail.xbe";write(input2,retail);
    const Bytes config{'[','x',']','\n'},hw{'h'};
    auto scope=e.scope;scope.source=rx.hash();scope.configuration=sha256(config);
    CombinedProbeRequest combined;combined.scope=scope;
    auto metrics=req;metrics.original_source=rx.hash();metrics.wrapper_component="metrics-wrapper";metrics.state_component="metrics-state";
    metrics.payload_component="metrics-payload";metrics.mailbox=true;p.entry_name="xbt_metrics_tick_publish";
    metrics.payload_record=encode_payload(p);metrics.expected_record_hash=sha256(metrics.payload_record);combined.metrics=metrics;
    p.entry_name="xbt_probe_drive_run";ProbeDriverRequest driver;driver.payload_record=encode_payload(p);driver.payload_hash=sha256(driver.payload_record);
    driver.experiment=sha256(Bytes{'e'});driver.call_va=0x11012;driver.target=0x11300;driver.context_reviewed=driver.file_delivery=driver.passive_io_reviewed=driver.ini_controlled=driver.reusable_run=true;
    driver.delay_calls=1800;combined.driver=driver;
    auto retail_base=t.path/"retail-base",retail_trial=t.path/"retail-trial";
    auto rb=export_combined_probes(input2,retail_base,combined,mock);
    auto ev=e;ev.scope=scope;MemorySession retail_session(ev,rb.candidate,{MemoryPhase::menu,MemoryPhase::gameplay,MemoryPhase::transition});
    auto rv=review;rv.source=rx.hash();
    auto matched=export_capacity_probe_pair(retail_base,retail_trial,combined,retail_session,rv);
    require(matched.cut_bytes==minimum_capacity_cut&&matched.baseline.driver==matched.trial.driver&&matched.baseline.locations==matched.trial.locations&&
        matched.trial_request.driver->delay_calls==1800&&matched.trial_request.driver->experiment!=driver.experiment,"matched retail placement and delay");
    require(verify_capacity_probe_pair(retail_base,retail_trial,combined,retail_session,rv).pair_id==matched.pair_id,"retail pair reconstruction");
    Xbe reduced(load(retail_trial/"default.xbe"));require(u32(*reduced.read(rv.writer_va,5),1)==32*MiB-minimum_capacity_cut,"retail capacity edit");
    Xbe original_trial(restore(reduced.bytes(),decode_journal(load(retail_trial/"combined.xbtj"))));
    auto raw_trial=Xbe(restore_workspace(original_trial,decode_workspace_receipt(original_trial,load(retail_trial/"workspace.xbtw"))));
    require(raw_trial.hash()==matched.raw_trial,"raw trial identity");
    auto archive=t.path/"retail-sessions",partition=t.path/"retail-e";fs::create_directory(archive);fs::create_directory(partition);
    std::vector<ProbePhaseRun> runs;
    for(auto phase:retail_session.phases())for(bool is_trial:{false,true})for(unsigned repeat=0;repeat<2;++repeat){
        auto& package=is_trial?retail_trial:retail_base;auto& request=is_trial?matched.trial_request:combined;auto& source=is_trial?raw_trial:rx;
        auto s=create_probe_session(archive,package,request,source,config,hw);
        auto& contract=s.prepared.contract;
        Bytes wire(88+24+200+4);put(wire,0,0x32524258);put(wire,4,2);put(wire,8,static_cast<std::uint32_t>(wire.size()));
        put(wire,12,1);put(wire,16,1);std::copy(contract.experiment.begin(),contract.experiment.end(),wire.begin()+24);
        std::copy(contract.run_id.begin(),contract.run_id.end(),wire.begin()+56);
        put(wire,88,1);put(wire,96,200);put(wire,104,1);put(wire,108,1);
        put(wire,112+8,1);put(wire,112+36,60);put(wire,112+156,1);put(wire,112+160,16384);
        auto pages=is_trial?2048u:1024u;put(wire,112+164,pages);put(wire,112+168,pages);put(wire,112+172,2);
        std::uint32_t crc=0xffffffffu;for(std::size_t i=0;i<wire.size()-4;++i){crc^=wire[i];for(unsigned k=0;k<8;++k)crc=(crc>>1)^((0u-(crc&1u))&0xedb88320u);}
        put(wire,wire.size()-4,~crc);write(partition/s.prepared.report_filename,wire);
        collect_probe_session(archive,partition,package,request,source,config,hw,contract.run_id);
        runs.push_back({contract.run_id,phase,is_trial,true,true});
    }
    auto comparison=compare_capacity_probe_sessions(archive,retail_base,retail_trial,combined,matched.trial_request,rx,retail_session,rv,config,hw,runs);
    require(comparison.comparable&&comparison.conservative_gain_bytes==4*MiB&&comparison.phases.size()==3,"retail archived comparison");
    OfflineCapacityStep step{retail_trial,runs,true,false};
    auto campaign=[&](std::span<const OfflineCapacityStep> steps){
        return replay_offline_capacity(archive,retail_base,combined,rx,ev,retail_session.phases(),rv,config,hw,steps);
    };
    auto retained=campaign(std::span(&step,1));
    require(retained.planning.plan().retained_cut==minimum_capacity_cut&&retained.retained_experiment==matched.trial.candidate&&
        retained.planning.next_cut().has_value()&&retained.decisions.front().outcome==TrialOutcome::works,"offline campaign retains experimental cut");
    rejects([&]{encode_memory_session(retained.planning);});
    require(offline_capacity_json(retained).find("\"patch_authorized\":false")!=std::string::npos,"offline retention not patch approval");
    auto no_review=step;no_review.local_qualification_reviewed=false;
    auto held=campaign(std::span(&no_review,1));require(!held.retained_experiment&&!held.planning.next_cut(),"missing review blocks escalation");
    auto incomplete=step;incomplete.runs.pop_back();
    require(!campaign(std::span(&incomplete,1)).planning.next_cut(),"incomplete runs block escalation");
    auto hard=step;hard.runs.clear();hard.local_hard_failure=true;
    auto failed=campaign(std::span(&hard,1));require(failed.planning.plan().failed_bound==minimum_capacity_cut&&!failed.retained_experiment,"local hard failure bounds cut");
    auto next_trial=t.path/"retail-next";
    auto next_pair=export_capacity_probe_pair(retail_base,next_trial,combined,retained.planning,rv);
    require(next_pair.cut_bytes>retained.planning.records().front().trial.cut_bytes,"next original-relative capacity cut");
    OfflineCapacityStep next_step{next_trial,{},true,true};
    std::array<OfflineCapacityStep,2> history{step,next_step};
    auto replay=campaign(history);
    require(replay.retained_experiment==matched.trial.candidate&&replay.planning.plan().failed_bound==next_pair.cut_bytes,"retain lower cut after failure");
    history[1].local_hard_failure=false;history[1].runs=runs;
    rejects([&]{campaign(history);});
    fs::remove(retail_trial/"pair-complete.sha256");rejects([&]{verify_capacity_probe_pair(retail_base,retail_trial,combined,retail_session,rv);});
    require(load(input2)==retail,"retail source unchanged");
}
void lifetime_install(){
    auto b=source();
    const Bytes game{0x90,0xff,0x15,0,0x20,1,0,0xff,0x15,4,0x20,1,0,0xc3};
    std::copy(game.begin(),game.end(),b.begin()+0x1000);put(b,0x2000,0x8000000e);put(b,0x2004,0x80000011);
    Xbe x(b);Bytes code{0xc3};Payload p{"xbt_lifetime_record",sha256(Bytes{'s'}),sha256(code),code,0,{}};
    LifetimeRequest req{x.hash(),{},encode_payload(p),true};req.payload_hash=sha256(req.payload_record);
    Temp t;auto input=t.path/"source.xbe";write(input,b);auto out=t.path/"lifetime";
    auto result=export_lifetime_recorder(input,out,req,mock);
    require(result.source==x.hash()&&result.hook_count==2&&result.candidate!=x.hash(),"lifetime export");
    require(verify_lifetime_recorder(out,req).candidate==result.candidate,"lifetime reconstruction");
    require(load(input)==b,"lifetime original untouched");
    auto wrong=req;wrong.payload_hash[0]^=1;rejects([&]{verify_lifetime_recorder(out,wrong);});
    rejects([&]{export_lifetime_recorder(input,out,req,mock);});
    auto candidate=load(out/"default.xbe");
    auto guest=std::make_unique<Guest>(candidate,result.state_va);Monitor monitor(std::move(guest));
    auto proof=capture_lifetime_recorder(monitor,out,req,"E:\\Games\\Test\\default.xbe");
    require(proof.snapshot.usable&&proof.snapshot.calls.empty()&&proof.identity.candidate==result.candidate,"empty lifetime capture");
    auto changed=std::make_unique<Guest>(candidate,result.state_va);changed->change_code=true;Monitor bad(std::move(changed));
    rejects([&]{capture_lifetime_recorder(bad,out,req,"E:\\Games\\Test\\default.xbe");});
    fs::remove(out/"complete.sha256");rejects([&]{verify_lifetime_recorder(out,req);});
    p.entry_name="xbt_lifetime_ledger";auto ledger=req;ledger.ledger=true;ledger.payload_record=encode_payload(p);ledger.payload_hash=sha256(ledger.payload_record);
    auto ledger_dir=t.path/"ledger";auto le=export_lifetime_recorder(input,ledger_dir,ledger,mock);
    require(le.ledger&&le.hook_count==2&&le.candidate!=result.candidate,"ledger installation");
    auto lg=std::make_unique<Guest>(load(ledger_dir/"default.xbe"),le.state_va);Monitor lm(std::move(lg));
    auto lp=capture_lifetime_recorder(lm,ledger_dir,ledger,"E:\\Games\\Test\\default.xbe");
    require(lp.ledger&&lp.ledger->usable&&lp.ledger->sequence==0,"ledger capture");
    auto wrong_mode=ledger;wrong_mode.ledger=false;rejects([&]{verify_lifetime_recorder(ledger_dir,wrong_mode);});
    auto published=ledger;published.mailbox=true;p.entry_name="xbt_lifetime_ledger_publish";
    published.payload_record=encode_payload(p);published.payload_hash=sha256(published.payload_record);
    auto pub_dir=t.path/"published";auto pe=export_lifetime_recorder(input,pub_dir,published,mock);
    require(pe.mailbox_va&&pe.mailbox_va!=pe.state_va&&verify_lifetime_recorder(pub_dir,published).mailbox_va==pe.mailbox_va,"ledger mailbox export");
    Xbe py(load(pub_dir/"default.xbe"));auto pm=py.read(pe.mailbox_va,4116);
    require(pm&&std::all_of(pm->begin(),pm->end(),[](auto v){return v==0;}),"empty ledger mailbox");
    rejects([&]{verify_lifetime_recorder(pub_dir,ledger);});
    auto pg=std::make_unique<Guest>(load(pub_dir/"default.xbe"),pe.state_va);Monitor pmon(std::move(pg));
    rejects([&]{capture_lifetime_recorder(pmon,pub_dir,published,"E:\\Games\\Test\\default.xbe");});
    auto missing=b;put(missing,0x2004,0x8000007d);Xbe incomplete(missing);wrong=req;wrong.source=incomplete.hash();
    write(t.path/"missing.xbe",missing);rejects([&]{export_lifetime_recorder(t.path/"missing.xbe",t.path/"blocked",wrong,mock);});
}
void arena_install(){
    auto b=source();
    const Bytes game{0x90,0x68,0,0,0,2,0xff,0x15,0,0x20,1,0,0xa3,0,0x33,1,0,
        0xa1,4,0x33,1,0,0x03,0xc1,0x3b,0x05,8,0x33,1,0,0x77,5,0xa3,4,0x33,1,0,
        0x90,0xff,0x35,0,0x33,1,0,0xff,0x15,4,0x20,1,0,0xc3};
    std::copy(game.begin(),game.end(),b.begin()+0x1000);put(b,0x2000,0x8000000e);put(b,0x2004,0x80000011);
    Xbe x(b);ArenaHighwaterRequest req;
    req.review={{x.hash(),sha256(Bytes{'h'}),sha256(Bytes{'c'}),"game/default.xbe"},0x11006,0x13300,0x13304,0x13308,32u*1024*1024,true};
    req.integer_context_reviewed=true;Bytes machine{0xc3};Payload p{"xbt_arena_highwater",sha256(Bytes{'s'}),sha256(machine),machine,0,{}};
    req.payload_record=encode_payload(p);req.payload_hash=sha256(req.payload_record);
    auto storage=allocate_workspace(x,arena_highwater_components(req),mock);Xbe y(storage.image);
    auto receipt=encode_workspace_receipt(storage.receipt);auto result=install_arena_highwater(y,receipt,req);
    require(result.original==x.hash()&&result.stores==std::vector<std::uint32_t>{0x11020}&&result.unclassified_cursor_references==0,"arena hooks");
    Xbe candidate(result.transaction.image);require((*candidate.read(0x11020,5))[0]==0xe9,"arena redirect");
    require(restore(candidate.bytes(),result.transaction)==storage.image,"arena rollback");
    auto bad=req;bad.integer_context_reviewed=false;rejects([&]{install_arena_highwater(y,receipt,bad);});
    bad=req;bad.review.capacity_bytes-=4096;rejects([&]{install_arena_highwater(y,receipt,bad);});
    bad=req;bad.payload_hash[0]^=1;rejects([&]{install_arena_highwater(y,receipt,bad);});
    rejects([&]{install_arena_highwater(candidate,receipt,req);});
    Temp t;auto input=t.path/"original.xbe";write(input,b);auto dir=t.path/"arena";
    auto exported=export_arena_highwater(input,dir,req,mock);
    require(exported.source==x.hash()&&exported.store_count==1&&verify_arena_highwater(dir,req).experiment==exported.experiment,"arena persistent export");
    require(load(input)==b,"arena original unchanged");
    auto changed_scope=req;changed_scope.review.scope.configuration[0]^=1;rejects([&]{verify_arena_highwater(dir,changed_scope);});
    rejects([&]{export_arena_highwater(input,dir,req,mock);});
    auto raw=load(dir/"default.xbe");auto g=std::make_unique<Guest>(raw,exported.state_va);Monitor monitor(std::move(g));
    auto capture=capture_arena_highwater(monitor,dir,req,"E:\\Games\\Test\\default.xbe");
    require(capture.identity.experiment==exported.experiment&&!capture.peak.usable,"arena capture empty");
    const std::vector phases{MemoryPhase::menu,MemoryPhase::gameplay,MemoryPhase::transition,MemoryPhase::movie};
    std::vector<ArenaRun> runs;unsigned char rid=1;
    for(auto phase:phases)for(unsigned k=0;k<2;++k){
        ArenaPeak first{true,true,0,1,12u*1024*1024,12u*1024*1024,req.review.capacity_bytes,"synthetic"};
        auto last=first;last.updates=10;last.peak_bytes=24u*1024*1024;
        runs.push_back({req.review.scope,sha256(Bytes{rid++}),phase,{exported,first},{exported,last},true,true});
    }
    auto qualification=qualify_arena_runs(dir,req,runs,phases);
    require(qualification.ready&&qualification.observed_peak_bytes==24u*1024*1024&&qualification.matched_phases==4,"arena repeated research qualification");
    require(arena_qualification_json(qualification).find("\"patch_authorized\":false")!=std::string::npos,"research only");
    auto bad_runs=runs;bad_runs.back().last.peak.updates=1;require(!qualify_arena_runs(dir,req,bad_runs,phases).ready,"stale");
    bad_runs=runs;bad_runs.back().run_id=bad_runs.front().run_id;require(!qualify_arena_runs(dir,req,bad_runs,phases).ready,"reused run");
    bad_runs=runs;bad_runs.back().last.identity.experiment[0]^=1;require(!qualify_arena_runs(dir,req,bad_runs,phases).ready,"wrong experiment");
    bad_runs=runs;bad_runs.pop_back();require(!qualify_arena_runs(dir,req,bad_runs,phases).ready,"missing phase run");
    fs::remove(dir/"complete.sha256");rejects([&]{verify_arena_highwater(dir,req);});
    auto published=req;published.mailbox=true;p.entry_name="xbt_arena_highwater_publish";
    published.payload_record=encode_payload(p);published.payload_hash=sha256(published.payload_record);
    auto pub_dir=t.path/"arena-mailbox";auto pe=export_arena_highwater(input,pub_dir,published,mock);
    require(pe.mailbox_va&&pe.mailbox_va!=pe.state_va&&verify_arena_highwater(pub_dir,published).mailbox_va==pe.mailbox_va,"arena mailbox export");
    Xbe py(load(pub_dir/"default.xbe"));auto pm=py.read(pe.mailbox_va,52);
    require(pm&&std::all_of(pm->begin(),pm->end(),[](auto v){return v==0;}),"empty arena mailbox");
    rejects([&]{verify_arena_highwater(pub_dir,req);});
}

void matched_arena(){
    auto b=source();
    const Bytes game{0x90,0x68,0,0,0,2,0xff,0x15,0,0x20,1,0,
        0xa3,0,0x33,1,0,0x85,0xc0,0x74,0x37,
        0xa3,4,0x33,1,0,0xb9,0,0,0,2,0x03,0xc1,0xa3,8,0x33,1,0,
        0xa1,4,0x33,1,0,0x03,0xc1,0x3b,0x05,8,0x33,1,0,0x77,5,0xa3,4,0x33,1,0,
        0x90,0xff,0x35,0,0x33,1,0,0xff,0x15,4,0x20,1,0,0xe8,0x30,0,0,0,0xc3};
    std::copy(game.begin(),game.end(),b.begin()+0x1000);b[0x107c]=0xc3;
    put(b,0x2000,0x8000000e);put(b,0x2004,0x80000011);
    put(b,0x2008,0x8000007d);put(b,0x200c,0x800000b5);put(b,0x2010,0x80000067);
    Xbe x(b);auto deps=discover_arena_dependencies(x,analyze(x));
    require(!deps.incomplete&&deps.groups.size()==1,"matched arena discovery");auto& g=deps.groups.front();
    DiagnosticRequest req;req.original_source=x.hash();req.calls={0x11047};req.original_target=0x1107c;
    req.wrapper_component="wrapper";req.state_component="metrics";req.payload_component="payload";
    req.reviewed=req.fx_context_reviewed=true;req.mode=DiagnosticMode::metrics;
    Bytes code{0xc3};Payload p{"xbt_native_metrics_tick",sha256(Bytes{'s'}),sha256(code),code,0,{}};
    req.payload_record=encode_payload(p);req.expected_record_hash=sha256(req.payload_record);
    Temp t;auto input=t.path/"original.xbe";write(input,b);auto base=t.path/"base",trial=t.path/"trial";
    auto exported=export_diagnostic(input,base,req,mock);
    constexpr std::uint32_t MiB=1024*1024;
    MemoryScope scope{x.hash(),sha256(Bytes{'h'}),sha256(Bytes{'c'}),"game/default.xbe"};
    CapacityEvidence e{scope,g.size_writer,32*MiB,24*MiB,2*MiB,true,true,true};
    MemorySession session(e,exported.candidate,{MemoryPhase::menu,MemoryPhase::gameplay,MemoryPhase::transition});
    auto before=session;ArenaDependencyReview review{{scope,g.root_call,g.pointer_slot,g.cursor_slot,g.limit_slot,g.capacity_bytes,true},true,true,true};
    auto pair=export_arena_pair(base,trial,session,review,req);
    require(pair.writer_va==g.size_writer&&pair.limit_writer_va==g.limit_size_writer&&pair.state_va==exported.state_va,"arena pair identities");
    require(verify_arena_pair(base,trial,before,review,req).plan==pair.plan,"arena pair reconstruction");
    require(begin_arena_pair(session,base,trial,review,req).trial==pair.trial&&!session.next_cut(),"pending matched arena");
    auto raw=load(trial/"default.xbe");Xbe candidate(raw);
    require(u32(*candidate.read(g.size_writer,5),1)==32*MiB-pair.cut_bytes&&
        u32(*candidate.read(g.limit_size_writer,5),1)==32*MiB-pair.cut_bytes,"two installed capacity edits");
    auto guest=std::make_unique<Guest>(raw,pair.state_va);Monitor monitor(std::move(guest));
    auto captured=capture_arena_pair(monitor,true,base,trial,before,review,req,"E:\\Games\\Test\\default.xbe",
        sha256(Bytes{'r'}),MemoryPhase::gameplay,false,false);
    require(captured.raw_proof.source==pair.raw_trial&&captured.observation.capture.source==pair.original&&
        captured.observation.candidate==pair.trial,"arena capture lineage");
    auto bad=std::make_unique<Guest>(raw,pair.state_va);bad->change_code=true;bad->changed_va=g.limit_size_writer;Monitor damaged(std::move(bad));
    rejects([&]{capture_arena_pair(damaged,true,base,trial,before,review,req,"E:\\Games\\Test\\default.xbe",
        sha256(Bytes{'r'}),MemoryPhase::gameplay,false,false);});
    fs::remove(trial/"complete.sha256");rejects([&]{verify_arena_pair(base,trial,before,review,req);});
    require(load(input)==b,"arena source unchanged");
}
void device_record_install(){
    auto b=source();Bytes code{0x90};
    auto word=[&](std::uint32_t v){for(unsigned i=0;i<4;++i)code.push_back(static_cast<std::uint8_t>(v>>(8*i)));};
    const std::array<std::uint32_t,13> pp{640,480,0x06,2,0x11,1,0,0,1,0x2a,0x40,60,1};
    for(unsigned i=0;i<pp.size();++i){code.insert(code.end(),{0xc7,0x05});word(0x13300+4*i);word(pp[i]);}
    code.push_back(0x68);word(0x13300);auto site=0x11000u+static_cast<std::uint32_t>(code.size());
    code.push_back(0xe8);word(0x11300-site-5);code.push_back(0xc3);
    std::copy(code.begin(),code.end(),b.begin()+0x1000);b[0x1300]=0xc2;b[0x1301]=4;b[0x1302]=0;
    Xbe x(b);DeviceRecordRequest req;req.symbols={x.hash(),sha256(Bytes{1}),{{0x11300,5849,"D3D8","D3DDevice_Reset_5849"}}};
    req.abi_reviewed=req.integer_context_reviewed=req.prefix_read_reviewed=true;
    Bytes machine{0xc3};Payload p{"xbt_device_record",sha256(Bytes{'s'}),sha256(machine),machine,0,{}};
    req.payload_record=encode_payload(p);req.payload_hash=sha256(req.payload_record);
    auto alloc=allocate_workspace(x,device_record_components(req),mock);Xbe storage(alloc.image);
    auto receipt=encode_workspace_receipt(alloc.receipt);auto result=install_device_recorder(storage,receipt,req);
    require(result.hooks.size()==1&&result.hooks[0].call_va==site&&result.hooks[0].argc==1,"device hook");
    Xbe y(result.transaction.image);require(restore(y.bytes(),result.transaction)==alloc.image,"device rollback");
    auto bad=req;bad.prefix_read_reviewed=false;rejects([&]{install_device_recorder(storage,receipt,bad);});
    bad=req;bad.payload_hash[0]^=1;rejects([&]{install_device_recorder(storage,receipt,bad);});
    rejects([&]{install_device_recorder(y,receipt,req);});
    // Regression: the original synthetic rel32 encoded as E8 73 01 00
    // aliases the reserved workspace in the deliberately bytewise scan.
    auto collision=b;put(collision,site-x.base()+1,0x11200-site-5);
    collision[0x1200]=0xc2;collision[0x1201]=4;collision[0x1202]=0;
    Xbe cx(collision);auto cr=req;cr.symbols.source=cx.hash();cr.symbols.symbols[0].va=0x11200;
    auto ca=allocate_workspace(cx,device_record_components(cr),mock);Xbe cs(ca.image);
    auto cb=encode_workspace_receipt(ca.receipt);
    bool collision_refused=false;
    try{(void)install_device_recorder(cs,cb,cr);}catch(const Error& e){
        collision_refused=std::string(e.what()).find("Original literal aliases device workspace")!=std::string::npos;
    }
    require(collision_refused,"device workspace alias guard preserved");
    Temp t;auto input=t.path/"original.xbe";write(input,b);auto dir=t.path/"device";
    auto ex=export_device_recorder(input,dir,req,mock);
    require(ex.hook_count==1&&ex.source==x.hash()&&verify_device_recorder(dir,req).experiment==ex.experiment,"device persistent export");
    auto raw=load(dir/"default.xbe");auto guest=std::make_unique<Guest>(raw,result.hooks[0].state_va);Monitor m(std::move(guest));
    auto capture=capture_device_recorder(m,dir,req,"E:\\Games\\Test\\default.xbe");
    require(capture.identity.experiment==ex.experiment&&capture.observations.size()==1&&
        classify_device_result(capture.observations[0].snapshot,false)==DeviceOutcome::unobserved,"device capture empty");
    auto changed=std::make_unique<Guest>(raw,result.hooks[0].state_va);changed->change_code=true;changed->changed_va=site;Monitor damaged(std::move(changed));
    rejects([&]{capture_device_recorder(damaged,dir,req,"E:\\Games\\Test\\default.xbe");});
    bad=req;bad.symbols.helper[0]^=1;rejects([&]{verify_device_recorder(dir,bad);});
    rejects([&]{export_device_recorder(input,dir,req,mock);});
    require(load(input)==b,"device original unchanged");
    fs::remove(dir/"complete.sha256");rejects([&]{verify_device_recorder(dir,req);});
    auto published=req;published.mailbox=true;p.entry_name="xbt_device_record_publish";
    published.payload_record=encode_payload(p);published.payload_hash=sha256(published.payload_record);
    auto pub_dir=t.path/"device-mailbox";auto pe=export_device_recorder(input,pub_dir,published,mock);
    require(pe.mailbox_vas.size()==1&&pe.mailbox_vas==verify_device_recorder(pub_dir,published).mailbox_vas,"device mailbox export");
    Xbe py(load(pub_dir/"default.xbe"));auto pm=py.read(pe.mailbox_vas.front(),100);
    require(pm&&std::all_of(pm->begin(),pm->end(),[](auto v){return v==0;}),"empty device mailbox");
    rejects([&]{verify_device_recorder(pub_dir,req);});
}
void combined_install(){
    auto b=source();
    Bytes game{0x90,0x68,0,0,0,2,0xff,0x15,0,0x20,1,0,0xa3,0,0x33,1,0,
        0xa1,4,0x33,1,0,0x03,0xc1,0x3b,0x05,8,0x33,1,0,0x77,5,0xa3,4,0x33,1,0,
        0x90,0xff,0x35,0,0x33,1,0,0xff,0x15,4,0x20,1,0};
    auto word=[&](std::uint32_t v){for(unsigned i=0;i<4;++i)game.push_back(static_cast<std::uint8_t>(v>>(8*i)));};
    const std::array<std::uint32_t,13> pp{640,480,6,2,0x11,1,0,0,1,0x2a,0x40,60,1};
    // Separate local device parameters, independent from arena slots.
    game.push_back(0x90);
    for(unsigned i=0;i<pp.size();++i){game.insert(game.end(),{0xc7,0x05});word(0x13340+4*i);word(pp[i]);}
    game.push_back(0x68);word(0x13340);
    auto site=0x11000u+static_cast<std::uint32_t>(game.size());game.push_back(0xe8);word(0x11300-site-5);
    auto drive_site=0x11000u+static_cast<std::uint32_t>(game.size());game.push_back(0xe8);word(0x11400-drive_site-5);game.push_back(0xc3);
    std::copy(game.begin(),game.end(),b.begin()+0x1000);b[0x1300]=0xc2;b[0x1301]=4;b[0x1302]=0;b[0x1400]=0xc3;
    put(b,0x2000,0x8000000e);put(b,0x2004,0x80000011);Xbe x(b);
    auto payload=[](const char* name){Bytes code{0xc3};return encode_payload(Payload{name,sha256(Bytes{'s'}),sha256(code),code,0,{}});};
    CombinedProbeRequest req;req.scope={x.hash(),sha256(Bytes{'h'}),sha256(Bytes{'c'}),"game/default.xbe"};
    auto lp=payload("xbt_lifetime_ledger_publish");req.ledger=LifetimeRequest{x.hash(),sha256(lp),lp,true,true,true};
    auto ap=payload("xbt_arena_highwater_publish");req.arena=ArenaHighwaterRequest{{req.scope,0x11006,0x13300,0x13304,0x13308,32u*1024*1024,true},sha256(ap),ap,true,true};
    auto dp=payload("xbt_device_record_publish");req.device=DeviceRecordRequest{{x.hash(),sha256(Bytes{1}),{{0x11300,5849,"D3D8","D3DDevice_Reset_5849"}}},sha256(dp),dp,true,true,true,true};
    auto parts=combined_probe_components(req);auto plan=plan_workspace(parts);
    for(auto& p:plan.components)if(p.part.name.ends_with("-payload"))require(p.offset%256==0,"combined payload alignment");
    auto allocation=allocate_workspace(x,parts,mock);Xbe storage(allocation.image);
    auto receipt=encode_workspace_receipt(allocation.receipt);
    auto v=install_combined_probes(storage,receipt,req);
    require(v.locations.size()==3&&v.hook_count==4,"combined recorder inventory");
    require(v.locations[0].spec.kind==ProbeKind::ledger&&v.locations[1].spec.kind==ProbeKind::arena&&v.locations[2].spec.site==site,"combined locations");
    Xbe y(v.transaction.image);
    require(restore(y.bytes(),v.transaction)==allocation.image&&y.bytes().size()==x.bytes().size()+32768,"one shared workspace and rollback");
    require((*y.read(0x11006,6))[0]==0xe8&&(*y.read(0x11020,5))[0]==0xe9&&(*y.read(site,5))[0]==0xe8,"combined redirects");
    auto wrong=req;wrong.ledger->mailbox=false;rejects([&]{combined_probe_components(wrong);});
    wrong=req;wrong.scope.configuration[0]^=1;rejects([&]{install_combined_probes(storage,receipt,wrong);});
    rejects([&]{install_combined_probes(y,receipt,req);});
    Temp t;auto source_path=t.path/"original.xbe";write(source_path,b);auto dir=t.path/"combined";
    auto ex=export_combined_probes(source_path,dir,req,mock);
    require(ex.candidate==v.transaction.candidate&&ex.locations==v.locations&&verify_combined_probes(dir,req).experiment==ex.experiment,"combined persistent package");
    wrong=req;wrong.device->symbols.helper[0]^=1;rejects([&]{verify_combined_probes(dir,wrong);});
    require(load(source_path)==b,"combined original unchanged");
    auto contract=combined_report_contract(dir,req,x,Bytes{'c'},Bytes{'h'},sha256(Bytes{'r'}));
    require(contract.experiment==ex.experiment&&contract.probes.size()==3,"combined report contract");
    rejects([&]{combined_report_contract(dir,req,x,Bytes{'x'},Bytes{'h'},sha256(Bytes{'r'}));});
    // Independent synthetic XBR2 encoder. All bodies explicitly unavailable,
    // except a ledger publication of an empty state in reports 2 and 4.
    auto report=[&](std::uint32_t seq,std::uint32_t gen){
        Bytes wire{'X','B','R','2'};
        auto w=[&](std::uint32_t v){for(unsigned i=0;i<4;++i)wire.push_back(static_cast<std::uint8_t>(v>>(8*i)));};
        w(2);w(0);w(3);w(seq);w(0);
        wire.insert(wire.end(),contract.experiment.begin(),contract.experiment.end());
        wire.insert(wire.end(),contract.run_id.begin(),contract.run_id.end());
        for(auto p:contract.probes){
            auto n=p.kind==ProbeKind::ledger?4096u:p.kind==ProbeKind::arena?32u:80u;
            auto g=p.kind==ProbeKind::ledger?gen:0u;
            w(static_cast<std::uint32_t>(p.kind));w(p.site);w(n);w(p.capacity);w(g?1:0);w(g);wire.resize(wire.size()+n);
        }
        put(wire,8,static_cast<std::uint32_t>(wire.size()+4));
        std::uint32_t crc=0xffffffffu;
        for(auto v:wire){crc^=v;for(unsigned k=0;k<8;++k)crc=(crc>>1)^((0u-(crc&1u))&0xedb88320u);}
        w(~crc);return wire;
    };
    std::array<fs::path,4> reports{t.path/"1.xbr",t.path/"2.xbr",t.path/"3.xbr",t.path/"4.xbr"};
    write(reports[0],report(1,0));write(reports[1],report(2,1));write(reports[2],report(3,0));write(reports[3],report(4,2));
    auto history=import_combined_reports(contract,reports);
    require(history.reports.size()==4&&history.last_generations[0]==2&&history.unavailable_rows==10,"combined history");
    auto reordered=reports;std::swap(reordered[1],reordered[2]);rejects([&]{import_combined_reports(contract,reordered);});
    write(reports[3],report(4,1));rejects([&]{import_combined_reports(contract,reports);});
    std::stop_source stop;stop.request_stop();rejects([&]{import_combined_reports(contract,reports,stop.get_token());});
    auto driver=req;auto driver_record=payload("xbt_probe_drive");
    driver.driver=ProbeDriverRequest{sha256(driver_record),sha256(Bytes{'e'}),sha256(Bytes{'r'}),driver_record,drive_site,0x11400,4,128,true,false};
    auto driver_dir=t.path/"driver";auto de=export_combined_probes(source_path,driver_dir,driver,mock);
    require(de.driver&&de.hook_count==5,"driver combined package");
    Xbe dx(load(driver_dir/"default.xbe"));
    auto cfg=dx.read(de.driver->config_va,500);
    require(cfg&&u32(*cfg,0)==0&&u32(*cfg,12)==3&&u32(*cfg,96)==de.locations[0].mailbox_va,"driver immutable descriptors and default off");
    require(verify_combined_probes(driver_dir,driver).driver==de.driver,"driver reconstruction");
    auto dc=combined_report_contract(driver_dir,driver,x,Bytes{'c'},Bytes{'h'},driver.driver->run_id);
    require(dc.experiment==driver.driver->experiment,"preassigned report identity");
    auto overlap=driver;overlap.driver->call_va=site;overlap.driver->target=0x11300;
    rejects([&]{export_combined_probes(source_path,t.path/"overlap",overlap,mock);});
    auto enabled=driver;enabled.driver->enabled=true;
    rejects([&]{verify_combined_probes(driver_dir,enabled);});
    auto file=driver;auto fr=payload("xbt_probe_drive_file");
    file.driver->payload_record=fr;file.driver->payload_hash=sha256(fr);file.driver->file_delivery=true;
    rejects([&]{combined_probe_components(file);});
    file.driver->passive_io_reviewed=true;
    rejects([&]{export_combined_probes(source_path,t.path/"missing-io",file,mock);});
    auto io=b;const std::array<std::uint32_t,5> ord{190,236,198,187,103};
    for(std::size_t i=0;i<ord.size();++i)put(io,0x2008+i*4,0x80000000u|ord[i]);
    Xbe ix(io);file.scope.source=ix.hash();file.ledger->source=ix.hash();file.arena->review.scope=file.scope;file.device->symbols.source=ix.hash();
    auto io_path=t.path/"io.xbe";write(io_path,io);auto io_dir=t.path/"file";
    auto fe=export_combined_probes(io_path,io_dir,file,mock);
    require(fe.driver&&fe.driver->delivery_va&&verify_combined_probes(io_dir,file).driver==fe.driver,"file delivery package");
    Xbe fx(load(io_dir/"default.xbe"));auto delivery=fx.read(fe.driver->delivery_va,16);
    require(delivery&&std::all_of(delivery->begin(),delivery->end(),[](auto v){return v==0;}),"delivery state empty");
    require(probe_delivery_filename(file.driver->run_id).size()==40,"FATX filename");
    auto root=t.path/"partition-e";fs::create_directory(root);
    rejects([&]{retrieve_combined_report(root,io_dir,file,ix,Bytes{'c'},Bytes{'h'});});
    auto delivered=report(1,0);
    std::copy(file.driver->experiment.begin(),file.driver->experiment.end(),delivered.begin()+24);
    std::copy(file.driver->run_id.begin(),file.driver->run_id.end(),delivered.begin()+56);
    auto reseal=[&](Bytes& wire){
        std::uint32_t crc=0xffffffffu;
        for(std::size_t i=0;i<wire.size()-4;++i){crc^=wire[i];for(unsigned k=0;k<8;++k)crc=(crc>>1)^((0u-(crc&1u))&0xedb88320u);}
        put(wire,wire.size()-4,~crc);
    };
    reseal(delivered);auto report_path=root/probe_delivery_filename(file.driver->run_id);
    write(report_path,delivered);
    auto received=retrieve_combined_report(root,io_dir,file,ix,Bytes{'c'},Bytes{'h'});
    require(received.sequence==1&&received.mailbox_report&&received.report_hash==sha256(delivered)&&load(report_path)==delivered,"read-only exact report retrieval");
    put(delivered,16,2);reseal(delivered);write(report_path,delivered);
    rejects([&]{retrieve_combined_report(root,io_dir,file,ix,Bytes{'c'},Bytes{'h'});});
    rejects([&]{retrieve_combined_report(root,io_dir,file,ix,Bytes{'x'},Bytes{'h'});});
    auto ini=file;auto ir=payload("xbt_probe_drive_ini");
    ini.driver->payload_record=ir;ini.driver->payload_hash=sha256(ir);ini.driver->ini_controlled=true;
    rejects([&]{export_combined_probes(io_path,t.path/"missing-ini",ini,mock);});
    auto ib=io;const std::array<std::uint32_t,3> ini_ord{326,202,219};
    for(std::size_t i=0;i<ini_ord.size();++i)put(ib,0x201c+i*4,0x80000000u|ini_ord[i]);
    Xbe ix2(ib);ini.scope.source=ix2.hash();ini.ledger->source=ix2.hash();ini.arena->review.scope=ini.scope;ini.device->symbols.source=ix2.hash();
    auto ini_path=t.path/"ini.xbe";write(ini_path,ib);auto ini_dir=t.path/"ini-controlled";
    auto ie=export_combined_probes(ini_path,ini_dir,ini,mock);
    require(ie.driver&&verify_combined_probes(ini_dir,ini).driver==ie.driver,"INI package reconstruction");
    Xbe iy(load(ini_dir/"default.xbe"));auto descriptor=probe_logging_descriptor(ini.scope,"xbetune.ini");
    auto embedded=iy.read(ie.driver->config_va+512,descriptor.size());
    require(embedded&&std::equal(embedded->begin(),embedded->end(),descriptor.begin()),"exact runtime INI descriptor");
    auto mixed=ini;mixed.driver->enabled=true;rejects([&]{combined_probe_components(mixed);});
    auto reusable=ini;auto rr=payload("xbt_probe_drive_run");reusable.driver->payload_record=rr;reusable.driver->payload_hash=sha256(rr);
    reusable.driver->reusable_run=true;reusable.driver->run_id={};
    const std::string base="[xbetune]\nmode=static\n";
    Bytes base_bytes(base.begin(),base.end());reusable.scope.configuration=sha256(base_bytes);reusable.arena->review.scope=reusable.scope;
    auto reuse_dir=t.path/"reusable";auto re=export_combined_probes(ini_path,reuse_dir,reusable,mock);
    auto first_id=sha256(Bytes{'1'}),second_id=sha256(Bytes{'2'});
    auto one=prepare_combined_run(reuse_dir,reusable,ix2,base_bytes,Bytes{'h'},first_id);
    auto two=prepare_combined_run(reuse_dir,reusable,ix2,base_bytes,Bytes{'h'},second_id);
    require(one.contract.candidate==two.contract.candidate&&one.contract.candidate==re.candidate&&
        one.contract.scope.configuration!=two.contract.scope.configuration&&one.report_filename!=two.report_filename&&
        one.package_manifest==two.package_manifest&&one.contract.run_id==first_id,"same executable distinct runs");
    require(std::equal(base_bytes.begin(),base_bytes.end(),one.ini.begin()),"preserve base INI bytes");
    rejects([&]{prepare_combined_run(reuse_dir,reusable,ix2,Bytes{'x'},Bytes{'h'},first_id);});
    rejects([&]{prepare_combined_run(reuse_dir,reusable,ix2,base_bytes,Bytes{'h'},Sha256{});});
    rejects([&]{combined_report_contract(reuse_dir,reusable,ix2,base_bytes,Bytes{'h'},first_id);});
    auto runwire=report(1,0);
    std::copy(one.contract.experiment.begin(),one.contract.experiment.end(),runwire.begin()+24);
    std::copy(first_id.begin(),first_id.end(),runwire.begin()+56);reseal(runwire);
    write(root/one.report_filename,runwire);
    require(retrieve_prepared_run(root,reuse_dir,reusable,ix2,base_bytes,Bytes{'h'},first_id).report_hash==sha256(runwire),"reusable retrieval");
    rejects([&]{retrieve_prepared_run(root,reuse_dir,reusable,ix2,base_bytes,Bytes{'h'},second_id);});
    auto sessions=t.path/"sessions";fs::create_directory(sessions);
    auto session=create_probe_session(sessions,reuse_dir,reusable,ix2,base_bytes,Bytes{'h'});
    auto next=create_probe_session(sessions,reuse_dir,reusable,ix2,base_bytes,Bytes{'h'});
    auto run=session.prepared.contract.run_id;
    require(run!=next.prepared.contract.run_id&&session.directory!=next.directory&&
        session.prepared.contract.candidate==next.prepared.contract.candidate,"OS random distinct session preparation");
    auto checked=verify_probe_session(sessions,reuse_dir,reusable,ix2,base_bytes,Bytes{'h'},run);
    require(checked.prepared.ini==session.prepared.ini&&load(session.directory/session.prepared.ini_name)==session.prepared.ini,"persistent preparation");
    rejects([&]{verify_probe_session(sessions,reuse_dir,reusable,ix2,base_bytes,Bytes{'x'},run);});
    rejects([&]{collect_probe_session(sessions,root,reuse_dir,reusable,ix2,base_bytes,Bytes{'h'},run);});
    std::copy(run.begin(),run.end(),runwire.begin()+56);reseal(runwire);
    auto incoming=root/session.prepared.report_filename;write(incoming,runwire);
    struct FtpFixture final:TcpChannel{
        Bytes b;std::size_t at=0;
        explicit FtpFixture(Bytes data):b(std::move(data)){}
        std::size_t read(std::span<std::uint8_t> out,Deadline,std::stop_token)override{
            auto n=std::min(out.size(),b.size()-at);std::copy_n(b.begin()+static_cast<std::ptrdiff_t>(at),n,out.begin());at+=n;return n;
        }
        void send(View,Deadline,std::stop_token)override{}
    };
    ProbeFtpEndpoint endpoint{"192.168.1.2","xbox","test",21,true,std::chrono::seconds(3)};
    const std::string ftp_reply="220 ready\r\n230 ok\r\n200 binary\r\n250 cwd\r\n227 (192,168,1,2,20,5)\r\n150 transfer\r\n226 done\r\n";
    auto connector=[&](std::string_view,std::uint16_t port,Deadline,std::stop_token)->std::unique_ptr<TcpChannel>{
        if(port==21)return std::make_unique<FtpFixture>(Bytes(ftp_reply.begin(),ftp_reply.end()));
        return std::make_unique<FtpFixture>(runwire);
    };
    auto collected=collect_probe_session_ftp(sessions,endpoint,reuse_dir,reusable,ix2,base_bytes,Bytes{'h'},run,{}, {},connector);
    require(collected.report_hash==sha256(runwire)&&load(incoming)==runwire,"collect exact report without remote modification");
    require(collect_probe_session(sessions,root,reuse_dir,reusable,ix2,base_bytes,Bytes{'h'},run).report_hash==collected.report_hash,"idempotent collection");
    auto archived=session.directory/"collected";
    fs::remove(incoming);
    require(verify_collected_probe_session(sessions,reuse_dir,reusable,ix2,base_bytes,Bytes{'h'},run).report_hash==collected.report_hash,"verify offline archive");
    // Another well-formed but different observation for the same run.
    auto different=report(1,1);
    std::copy(session.prepared.contract.experiment.begin(),session.prepared.contract.experiment.end(),different.begin()+24);
    std::copy(run.begin(),run.end(),different.begin()+56);reseal(different);write(incoming,different);
    rejects([&]{collect_probe_session(sessions,root,reuse_dir,reusable,ix2,base_bytes,Bytes{'h'},run);});
    require(load(archived/"private.xbr")==runwire,"conflict did not overwrite");
    auto readable=load(archived/"report.json");require(std::string(readable.begin(),readable.end()).find("\"patch_authorized\":false")!=std::string::npos,"no patch authority");
    fs::remove(archived/"complete.sha256");
    rejects([&]{verify_collected_probe_session(sessions,reuse_dir,reusable,ix2,base_bytes,Bytes{'h'},run);});
    fs::remove(next.directory/"prepared.sha256");
    rejects([&]{verify_probe_session(sessions,reuse_dir,reusable,ix2,base_bytes,Bytes{'h'},next.prepared.contract.run_id);});
    require(sha256(load(reuse_dir/"default.xbe"))==re.candidate,"reusable candidate unchanged");
    // Independent metrics call at the existing driver site, without a
    // driver hook there. Original import table supplies all three APIs.
    auto metrics_bytes=b;put(metrics_bytes,0x2008,0x8000007d);put(metrics_bytes,0x200c,0x800000b5);put(metrics_bytes,0x2010,0x80000067);
    Xbe mx(metrics_bytes);auto mr=req;mr.scope.source=mx.hash();mr.ledger->source=mx.hash();mr.arena->review.scope=mr.scope;mr.device->symbols.source=mx.hash();
    auto mp=payload("xbt_metrics_tick_publish");
    mr.metrics=DiagnosticRequest{mx.hash(),{drive_site},0x11400,"metrics-wrapper","metrics-state","metrics-payload",DiagnosticMode::metrics,true,true,mp,sha256(mp),true};
    auto ma=allocate_workspace(mx,combined_probe_components(mr),mock);Xbe ms(ma.image);
    auto mv=install_combined_probes(ms,encode_workspace_receipt(ma.receipt),mr);
    require(mv.locations.size()==4&&mv.locations[0].spec.kind==ProbeKind::metrics&&mv.locations[0].mailbox_words==55&&
        mv.locations[0].mailbox_va==mv.locations[0].state_va+200&&mv.hook_count==5,"combined metrics location");
    auto mrpath=t.path/"metrics.xbe";write(mrpath,metrics_bytes);auto mdir=t.path/"metrics";
    auto me=export_combined_probes(mrpath,mdir,mr,mock);
    require(verify_combined_probes(mdir,mr).candidate==me.candidate,"metrics reconstruction");
    // Independent graphics trial: same workspace, metrics and device
    // recorder plus separate driver hook. Synthetic archived reports.
    auto gb=ib;
    put(gb,0x2028,0x8000007d);put(gb,0x202c,0x800000b5);
    auto metrics_site=drive_site+5;
    auto off=static_cast<std::size_t>(metrics_site-0x10000);
    gb[off]=0xe8;put(gb,off+1,0x11500-metrics_site-5);gb[off+5]=0xc3;gb[0x1500]=0xc3;
    Xbe gx(gb);auto gpath=t.path/"graphics-original.xbe";write(gpath,gb);
    auto gr=reusable;gr.scope.source=gx.hash();gr.ledger.reset();gr.arena.reset();
    gr.device->symbols.source=gx.hash();
    auto retained=payload("xbt_device_record_retained");gr.device->retained=true;gr.device->payload_record=retained;gr.device->payload_hash=sha256(retained);
    gr.metrics=DiagnosticRequest{gx.hash(),{metrics_site},0x11500,"metrics-wrapper","metrics-state","metrics-payload",DiagnosticMode::metrics,true,true,mp,sha256(mp),true};
    auto gbase=t.path/"graphics-base",gtrial=t.path/"graphics-trial";
    auto ge=export_combined_probes(gpath,gbase,gr,mock);
    Xbe retained_image(load(gbase/"default.xbe"));auto retained_cfg=retained_image.read(ge.driver->config_va,500);
    require(ge.locations.size()==2&&ge.locations[1].retained&&ge.locations[1].mailbox_words==25&&
        retained_cfg&&u32(*retained_cfg,112)==0x80000019u,"retained device descriptor");
    auto wrong_mode=gr;wrong_mode.device->retained=false;rejects([&]{verify_combined_probes(gbase,wrong_mode);});
    DisplayReductionReview review;review.scope=gr.scope;review.symbols=gr.device->symbols;
    review.reduction=DisplayReduction::color16;
    review.lifecycle_reviewed=review.consumers_reviewed=review.layout_reviewed=review.color_alpha_dither_reviewed=true;
    review.sites.push_back({site,0x11300,pp});
    auto pair=export_display_probe_pair(gbase,gtrial,gr,review);
    require(pair.baseline.candidate==ge.candidate&&pair.baseline.driver==pair.trial.driver&&pair.baseline.locations==pair.trial.locations&&
        pair.minimum_nominal_saving==1228800&&pair.trial_request.driver->experiment!=gr.driver->experiment,"matched graphics pair");
    require(verify_display_probe_pair(gbase,gtrial,gr,review).pair_id==pair.pair_id,"matched graphics reconstruction");
    auto raw=generate_display_experiment(gx,review);Xbe trial_raw(raw.transaction.image);
    auto ga=t.path/"graphics-sessions";fs::create_directory(ga);
    std::vector<ProbePhaseRun> declarations;
    std::array<MemoryPhase,1> phases{MemoryPhase::gameplay};
    auto capture=[&](bool trial,bool mismatch){
        auto& package=trial?gtrial:gbase;auto& request=trial?pair.trial_request:gr;auto& source=trial?trial_raw:gx;
        auto s=create_probe_session(ga,package,request,source,base_bytes,Bytes{'h'});
        auto& contract=s.prepared.contract;
        Bytes wire(88+24+200+24+80+4);
        put(wire,0,0x32524258);put(wire,4,2);put(wire,8,static_cast<std::uint32_t>(wire.size()));put(wire,12,2);put(wire,16,1);
        std::copy(contract.experiment.begin(),contract.experiment.end(),wire.begin()+24);std::copy(contract.run_id.begin(),contract.run_id.end(),wire.begin()+56);
        put(wire,88,1);put(wire,96,200);put(wire,104,1);put(wire,108,1);
        put(wire,112+8,1);put(wire,112+36,60);put(wire,112+156,1);put(wire,112+160,16384);
        auto pages=trial?1344u:1024u;put(wire,112+164,pages);put(wire,112+168,pages);put(wire,112+172,2);
        constexpr std::size_t row=312,body=row+24;
        put(wire,row,4);put(wire,row+4,site);put(wire,row+8,80);put(wire,row+16,1);put(wire,row+20,1);
        put(wire,body+8,1);put(wire,body+12,1);
        auto fields=trial?raw.sites[0].expected_fields:pp;if(mismatch)fields[2]=pp[2];
        for(std::size_t i=0;i<fields.size();++i)put(wire,body+20+i*4,fields[i]);
        reseal(wire);write(root/s.prepared.report_filename,wire);
        collect_probe_session(ga,root,package,request,source,base_bytes,Bytes{'h'},contract.run_id);
        return ProbePhaseRun{contract.run_id,MemoryPhase::gameplay,trial,true,true};
    };
    for(bool trial:{false,true})for(unsigned n=0;n<2;++n)declarations.push_back(capture(trial,false));
    auto compare=[&](bool reviewed){return compare_display_probe_sessions(ga,gbase,gtrial,gr,gx,review,base_bytes,Bytes{'h'},declarations,phases,reviewed);};
    auto good=compare(true);
    require(good.retain_for_experiment&&good.requests.matched==4&&good.measurements.conservative_gain_bytes==320*4096,"archived graphics comparison");
    require(!compare(false).retain_for_experiment,"graphics local qualification required");
    declarations.back()=capture(true,true);auto mismatch=compare(true);
    require(!mismatch.retain_for_experiment&&mismatch.requests.different==1,"runtime device mismatch blocks retention");
    fs::remove(gtrial/"pair-complete.sha256");rejects([&]{verify_display_probe_pair(gbase,gtrial,gr,review);});
    require(load(gpath)==gb,"graphics source unchanged");
    fs::remove(dir/"complete.sha256");rejects([&]{verify_combined_probes(dir,req);});
}
void surface_install(){
    auto b=source();
    // The synthetic texture PUSH stream contains unaligned scalar
    // patterns near 0x16800. Separate virtual workspace placement
    // from them without exempting any bytes from production guards.
    put(b,0x400+2*56+8,0x80000);put(b,0x10c,0x83000);
    Bytes code{0x90};
    auto word=[&](std::uint32_t v){for(unsigned i=0;i<4;++i)code.push_back(static_cast<std::uint8_t>(v>>(8*i)));};
    auto push=[&](std::uint32_t v){code.push_back(0x68);word(v);};
    auto call=[&](std::uint32_t target){auto site=0x11000u+static_cast<std::uint32_t>(code.size());code.push_back(0xe8);word(target-site-5);return site;};
    const std::array<std::uint32_t,13> fields{640,480,6,2,0x11,1,0,0,1,0x2a,0x40,60,1};
    auto params=[&]{for(unsigned i=0;i<fields.size();++i){code.insert(code.end(),{0xc7,0x05});word(0x13340+4*i);word(fields[i]);}push(0x13340);};
    params();auto initial=call(0x11800);
    push(0x13300);push(0x06);push(480);push(640);auto create=call(0x11810);
    code.insert(code.end(),{0xff,0x35});word(0x13300);auto release=call(0x11820);
    push(0x13304);push(1);push(0x0c);push(0);push(0);push(256);push(256);auto texture=call(0x11860);
    code.insert(code.end(),{0xff,0x35});word(0x13304);auto texture_release=call(0x11820);
    auto tick=call(0x11830);params();auto reset=call(0x11840),drive=call(0x11850);code.push_back(0xc3);
    std::copy(code.begin(),code.end(),b.begin()+0x1000);
    for(auto o:{0x1830,0x1850})b[o]=0xc3;
    for(auto o:{0x1800,0x1840}){b[o]=0xc2;b[o+1]=4;b[o+2]=0;}
    b[0x1810]=0xc2;b[0x1811]=16;b[0x1812]=0;b[0x1820]=0xc2;b[0x1821]=4;b[0x1822]=0;
    b[0x1860]=0xc2;b[0x1861]=28;b[0x1862]=0;
    Xbe x(b);SymbolScan scan{x.hash(),sha256(Bytes{1}),{
        {0x11800,5849,"D3D8","Direct3D_CreateDevice_4_5849"},
        {0x11810,5849,"D3D8","D3DDevice_CreateImageSurface_5849"},
        {0x11820,5849,"D3D8","D3DResource_Release_5849"},
        {0x11840,5849,"D3D8","D3DDevice_Reset_5849"},
        {0x11860,5849,"D3D8","D3DDevice_CreateTexture_5849"}}};
    auto sites=discover_surface_hooks(x,scan,tick,0x11830);
    require(sites.size()==7&&sites[0].call_va==initial&&sites[0].kind==SurfaceHookKind::initial_device&&
        sites[1].call_va==create&&sites[1].nominal_bytes==1228800&&sites[2].call_va==release&&
        sites[3].call_va==texture&&sites[3].kind==SurfaceHookKind::texture&&sites[3].nominal_bytes==43704&&
        sites[4].call_va==texture_release&&sites[5].call_va==tick&&sites[6].call_va==reset,"surface discovery inventory");
    Bytes ret{0xc3};auto payload=[&](const char* name){return encode_payload(Payload{name,sha256(Bytes{'s'}),sha256(ret),ret,0,{}});};
    auto p=payload("xbt_surface_ledger_publish");
    SurfaceRecordRequest sr{scan,sha256(p),p,sites,true,true,true,true,true,true};
    CombinedProbeRequest req;req.scope={x.hash(),sha256(Bytes{'h'}),sha256(Bytes{'c'}),"default.xbe"};req.surface=sr;
    auto dp=payload("xbt_probe_drive");ProbeDriverRequest d;d.payload_hash=sha256(dp);d.payload_record=dp;
    d.experiment=sha256(Bytes{'e'});d.run_id=sha256(Bytes{'r'});d.call_va=drive;d.target=0x11850;d.context_reviewed=true;req.driver=d;
    auto parts=combined_probe_components(req);auto alloc=allocate_workspace(x,parts,mock);Xbe storage(alloc.image);
    auto receipt=encode_workspace_receipt(alloc.receipt);
    require(alloc.receipt.code_va==0x93000,"isolated synthetic graphics workspace");
    for(std::size_t i=0;i+4<=b.size();++i){
        auto value=u32(b,i);
        require(value<alloc.receipt.code_va||std::uint64_t(value)>=std::uint64_t(alloc.receipt.data_va)+alloc.receipt.data_bytes,
            "Synthetic fixture unexpectedly aliases graphics workspace");
    }
    auto installed=install_surface_recorder(storage,receipt,sr);
    require(installed.hooks.size()==7&&restore(installed.transaction.image,installed.transaction)==alloc.image,"surface standalone rollback");
    auto& create_code=installed.hooks[1].code;const Bytes skip{0x31,0xd2,0x85,0xc0,0x78,0x06,0x8b,0x15,0,0x33,1,0};
    require(std::search(create_code.begin(),create_code.end(),skip.begin(),skip.end())!=create_code.end()&&
        create_code[create_code.size()-3]==0xc2&&create_code[create_code.size()-2]==16,"success-only output slot read and stdcall cleanup");
    require(installed.hooks[2].code[installed.hooks[2].code.size()-2]==4,"release argument cleanup");
    require(installed.hooks[3].code[installed.hooks[3].code.size()-2]==28,"texture seven argument cleanup");
    auto v=install_combined_probes(storage,receipt,req);
    require(v.locations.size()==1&&v.locations[0].spec.kind==ProbeKind::surface&&v.locations[0].mailbox_words==261&&
        v.hook_count==8&&v.driver,"surface driver integration");
    Xbe y(v.transaction.image);auto config=y.read(v.driver->config_va,500);
    require(config&&u32(*config,80)==5&&u32(*config,92)==261&&u32(*config,96)==installed.mailbox_va&&
        restore(y.bytes(),v.transaction)==alloc.image,"surface driver descriptor");
    auto wrong=sr;wrong.sites[1].nominal_bytes++;rejects([&]{install_surface_recorder(storage,receipt,wrong);});
    wrong=sr;wrong.output_read_reviewed=false;rejects([&]{surface_record_components(wrong);});
    wrong=sr;wrong.sites.pop_back();rejects([&]{install_surface_recorder(storage,receipt,wrong);});
    auto bad=scan;bad.symbols.push_back({0x11820,5849,"D3D8LTCG","D3DResource_Release"});rejects([&]{discover_surface_hooks(x,bad,tick,0x11830);});
    auto overlap=req;overlap.driver->call_va=tick;overlap.driver->target=0x11830;
    rejects([&]{install_combined_probes(storage,receipt,overlap);});
    Temp t;auto input=t.path/"original.xbe",dir=t.path/"surface";write(input,b);
    auto ex=export_combined_probes(input,dir,req,mock);
    require(ex.candidate==v.transaction.candidate&&verify_combined_probes(dir,req).experiment==ex.experiment&&load(input)==b,"sealed surface package");
    auto contract=combined_report_contract(dir,req,x,Bytes{'c'},Bytes{'h'},d.run_id);
    require(contract.probes.size()==1&&contract.probes[0].kind==ProbeKind::surface,"surface contract");
    auto shared=req;auto device_payload=payload("xbt_device_record_retained");
    shared.device=DeviceRecordRequest{scan,sha256(device_payload),device_payload,true,true,true,true,true};
    auto both=allocate_workspace(x,combined_probe_components(shared),mock);Xbe empty(both.image);
    auto br=encode_workspace_receipt(both.receipt);
    auto separate_device=install_device_recorder(empty,br,*shared.device);
    auto separate_surface=install_surface_recorder(empty,br,sr);
    auto merged=install_combined_probes(empty,br,shared);Xbe combined(merged.transaction.image);
    require(merged.hook_count==8&&merged.locations.size()==3&&merged.locations[0].spec.site==initial&&
        merged.locations[1].spec.site==reset&&merged.locations[2].spec.kind==ProbeKind::surface,"unique shared hook inventory");
    auto analysis=analyze(combined);
    for(auto& d:separate_device.hooks){
        auto guard=std::find_if(separate_surface.hooks.begin(),separate_surface.hooks.end(),[&](auto& g){return g.site.call_va==d.call_va;});
        require(guard!=separate_surface.hooks.end(),"shared guard exists");
        auto first=analysis.instruction(d.call_va),tail=analysis.instruction(guard->wrapper_va+static_cast<std::uint32_t>(guard->code.size())-5);
        require(first&&first->target==guard->wrapper_va&&tail&&tail->flow==Flow::jump&&tail->target==d.wrapper_va,"shared tail dispatch");
        auto original_calls=std::count_if(analysis.references.begin(),analysis.references.end(),[&](auto ref){return ref.kind==RefKind::call&&ref.to==d.target;});
        require(original_calls==1,"original device called once");
    }
    require(restore(combined.bytes(),merged.transaction)==both.image,"shared rollback");
    auto bd=t.path/"shared";auto be=export_combined_probes(input,bd,shared,mock);
    require(be.candidate==merged.transaction.candidate&&verify_combined_probes(bd,shared).experiment==be.experiment,"shared package verification");
    auto changed=shared;changed.device->symbols.helper[0]^=1;rejects([&]{install_combined_probes(empty,br,changed);});
    changed=shared;changed.driver->call_va=reset;changed.driver->target=0x11840;rejects([&]{install_combined_probes(empty,br,changed);});
}
void secondary_pair(){
    auto b=source();put(b,0x400+2*56+8,0x80000);put(b,0x10c,0x83000);
    const std::array<std::uint32_t,8> imports{103,190,236,198,187,326,202,219};
    for(std::size_t i=0;i<imports.size();++i)put(b,0x2008+i*4,0x80000000u|imports[i]);
    Bytes code{0x90};
    auto word=[&](std::uint32_t v){for(unsigned i=0;i<4;++i)code.push_back(static_cast<std::uint8_t>(v>>(8*i)));};
    auto push=[&](std::uint32_t v){code.push_back(0x68);word(v);};
    auto slot=[&](std::uint32_t v){code.insert(code.end(),{0xff,0x35});word(v);};
    auto call=[&](std::uint32_t target){auto va=0x11000u+static_cast<std::uint32_t>(code.size());code.push_back(0xe8);word(target-va-5);return va;};
    push(0x13300);push(6);push(720);push(1280);auto creation=call(0x11800);
    push(0);slot(0x13300);call(0x11810);slot(0x13300);call(0x11820);
    auto tick=call(0x11830),metrics=call(0x11840),driver_site=call(0x11850);code.push_back(0xc3);
    std::copy(code.begin(),code.end(),b.begin()+0x1000);
    for(auto [o,n]:std::array<std::pair<unsigned,unsigned>,3>{{{0x1800,16},{0x1810,8},{0x1820,4}}}){b[o]=0xc2;b[o+1]=static_cast<std::uint8_t>(n);b[o+2]=0;}
    for(auto o:{0x1830,0x1840,0x1850})b[o]=0xc3;
    Xbe x(b);SymbolScan scan{x.hash(),sha256(Bytes{1}),{
        {0x11800,5849,"D3D8","D3DDevice_CreateImageSurface_5849"},
        {0x11810,5849,"D3D8","D3DDevice_SetRenderTarget_5849"},
        {0x11820,5849,"D3D8","D3DResource_Release_5849"}}};
    auto sites=discover_surface_hooks(x,scan,tick,0x11830);
    Bytes ret{0xc3};auto payload=[&](const char* name){return encode_payload(Payload{name,sha256(Bytes{'s'}),sha256(ret),ret,0,{}});};
    auto sp=payload("xbt_surface_ledger_publish"),mp=payload("xbt_metrics_tick_publish"),dp=payload("xbt_probe_drive_run");
    const Bytes config{'[','x',']','\n'},hw{'h'};
    CombinedProbeRequest req;req.scope={x.hash(),sha256(hw),sha256(config),"default.xbe"};
    req.surface=SurfaceRecordRequest{scan,sha256(sp),sp,sites,true,true,true,true,true,true};
    req.metrics=DiagnosticRequest{x.hash(),{metrics},0x11840,"metrics-wrapper","metrics-state","metrics-payload",DiagnosticMode::metrics,true,true,mp,sha256(mp),true};
    ProbeDriverRequest d;d.payload_hash=sha256(dp);d.payload_record=dp;d.experiment=sha256(Bytes{'e'});d.call_va=driver_site;d.target=0x11850;
    d.context_reviewed=d.file_delivery=d.passive_io_reviewed=d.ini_controlled=d.reusable_run=true;d.delay_calls=1800;req.driver=d;
    SecondaryFormatReview review;review.scope=req.scope;review.symbols=scan;
    review.sites.push_back({creation,0x11800,0x13300,1280,720,6});
    review.private_secondary_reviewed=review.ownership_reviewed=review.consumers_reviewed=review.layout_reviewed=review.color_alpha_dither_reviewed=true;
    Temp t;auto input=t.path/"original.xbe",base=t.path/"baseline",trial=t.path/"trial";
    write(input,b);auto baseline=export_combined_probes(input,base,req,mock);
    auto pair=export_secondary_probe_pair(base,trial,req,review);
    require(pair.baseline.candidate==baseline.candidate&&pair.baseline.locations==pair.trial.locations&&pair.baseline.driver==pair.trial.driver&&
        pair.trial_request.surface->sites[0].format==5&&pair.trial_request.surface->sites[0].nominal_bytes==1843200&&
        pair.trial_request.driver->experiment!=d.experiment,"matched secondary instrumentation");
    require(verify_secondary_probe_pair(base,trial,req,review).pair_id==pair.pair_id,"secondary pair reconstruction");
    auto raw=generate_secondary_format_experiment(x,review);Xbe modified(raw.transaction.image);
    auto archive=t.path/"archive",partition=t.path/"partition";fs::create_directory(archive);fs::create_directory(partition);
    std::vector<ProbePhaseRun> runs;std::array<MemoryPhase,1> phases{MemoryPhase::gameplay};
    auto capture=[&](bool is_trial,unsigned count){
        auto& package=is_trial?trial:base;auto& request=is_trial?pair.trial_request:req;auto& source=is_trial?modified:x;
        auto s=create_probe_session(archive,package,request,source,config,hw);auto& contract=s.prepared.contract;
        Bytes wire(88+24+200+24+1024+4);
        put(wire,0,0x32524258);put(wire,4,2);put(wire,8,static_cast<std::uint32_t>(wire.size()));put(wire,12,2);put(wire,16,1);
        std::copy(contract.experiment.begin(),contract.experiment.end(),wire.begin()+24);
        std::copy(contract.run_id.begin(),contract.run_id.end(),wire.begin()+56);
        put(wire,88,1);put(wire,96,200);put(wire,104,1);put(wire,108,1);
        put(wire,120,1);put(wire,148,60);put(wire,268,1);put(wire,272,16384);
        auto pages=is_trial?1474u:1024u;put(wire,276,pages);put(wire,280,pages);put(wire,284,2);
        constexpr std::size_t row=312,body=336;
        put(wire,row,5);put(wire,row+8,1024);put(wire,row+16,1);put(wire,row+20,1);
        auto nominal=is_trial?1843200u:3686400u;
        // Completed creates, distinct pointers and creation identities.
        put(wire,body+8,count);put(wire,body+28,count);put(wire,body+44,count);put(wire,body+48,count*nominal);put(wire,body+52,count*nominal);
        for(unsigned i=0;i<count;++i){auto off=body+64+20*i;put(wire,off,0x200000+i*4096);put(wire,off+4,nominal);put(wire,off+8,creation);put(wire,off+12,i+1);}
        std::uint32_t crc=0xffffffffu;for(std::size_t i=0;i<wire.size()-4;++i){crc^=wire[i];for(unsigned k=0;k<8;++k)crc=(crc>>1)^((0u-(crc&1u))&0xedb88320u);}
        put(wire,wire.size()-4,~crc);write(partition/s.prepared.report_filename,wire);
        collect_probe_session(archive,partition,package,request,source,config,hw,contract.run_id);
        return ProbePhaseRun{contract.run_id,MemoryPhase::gameplay,is_trial,true,true};
    };
    for(bool is_trial:{false,true})for(unsigned n=0;n<2;++n)runs.push_back(capture(is_trial,1));
    auto compare=[&](bool reviewed){return compare_secondary_probe_sessions(archive,base,trial,req,x,review,config,hw,runs,phases,reviewed);};
    auto good=compare(true);require(good.retain_for_experiment&&good.matching_live_inventory&&good.sites.size()==1&&
        good.sites[0].nominal_live_saving==1843200&&good.measurements.conservative_gain_bytes==450*4096,"archived secondary comparison");
    require(!compare(false).retain_for_experiment,"secondary local review required");
    runs.back()=capture(true,2);require(!compare(true).matching_live_inventory&&!compare(true).retain_for_experiment,"changed live inventory refused");
    fs::remove(trial/"pair-complete.sha256");rejects([&]{verify_secondary_probe_pair(base,trial,req,review);});
    require(load(input)==b,"secondary original unchanged");
}
void secondary_resize_pair(){
    auto b=source();put(b,0x400+2*56+8,0x80000);put(b,0x10c,0x83000);
    const std::array<std::uint32_t,8> imports{103,190,236,198,187,326,202,219};
    for(std::size_t i=0;i<imports.size();++i)put(b,0x2008+i*4,0x80000000u|imports[i]);
    Bytes code{0x90};
    auto word=[&](std::uint32_t v){for(unsigned i=0;i<4;++i)code.push_back(static_cast<std::uint8_t>(v>>(8*i)));};
    auto push=[&](std::uint32_t v){code.push_back(0x68);word(v);};
    auto slot=[&](std::uint32_t v){code.insert(code.end(),{0xff,0x35});word(v);};
    auto call=[&](std::uint32_t target){auto va=0x11000u+static_cast<std::uint32_t>(code.size());code.push_back(0xe8);word(target-va-5);return va;};
    push(0x13300);push(6);push(720);push(1280);auto creation=call(0x11800);
    push(0x13304);push(0x2a);push(720);push(1280);auto depth=call(0x11800);
    // This independent small surface is never part of the resize group.
    push(0x13308);push(6);push(256);push(256);auto unselected=call(0x11800);
    slot(0x13304);slot(0x13300);auto binding=call(0x11810);
    const std::array<std::uint32_t,6> fields{0,0,1280,720,0,0x3f800000};
    for(unsigned i=0;i<6;++i){code.insert(code.end(),{0xc7,0x05});word(0x13340+4*i);word(fields[i]);}
    push(0x13340);auto viewport=call(0x11860);
    slot(0x13300);call(0x11820);slot(0x13304);call(0x11820);slot(0x13308);call(0x11820);
    auto tick=call(0x11830),metrics=call(0x11840),driver_site=call(0x11850);code.push_back(0xc3);
    std::copy(code.begin(),code.end(),b.begin()+0x1000);
    for(auto [o,n]:std::array<std::pair<unsigned,unsigned>,3>{{{0x1800,16},{0x1810,8},{0x1820,4}}}){b[o]=0xc2;b[o+1]=static_cast<std::uint8_t>(n);b[o+2]=0;}
    for(auto o:{0x1830,0x1840,0x1850})b[o]=0xc3;
    b[0x1860]=0xc2;b[0x1861]=4;b[0x1862]=0;
    Xbe x(b);SymbolScan scan{x.hash(),sha256(Bytes{1}),{
        {0x11800,5849,"D3D8","D3DDevice_CreateImageSurface_5849"},
        {0x11810,5849,"D3D8","D3DDevice_SetRenderTarget_5849"},
        {0x11820,5849,"D3D8","D3DResource_Release_5849"},
        {0x11860,5849,"D3D8","D3DDevice_SetViewport_5849"}}};
    auto sites=discover_surface_hooks(x,scan,tick,0x11830);
    Bytes ret{0xc3};auto payload=[&](const char* name){return encode_payload(Payload{name,sha256(Bytes{'s'}),sha256(ret),ret,0,{}});};
    auto sp=payload("xbt_surface_ledger_publish"),mp=payload("xbt_metrics_tick_publish"),dp=payload("xbt_probe_drive_run");
    const Bytes config{'[','x',']','\n'},hw{'h'};
    CombinedProbeRequest req;req.scope={x.hash(),sha256(hw),sha256(config),"default.xbe"};
    req.surface=SurfaceRecordRequest{scan,sha256(sp),sp,sites,true,true,true,true,true,true};
    req.metrics=DiagnosticRequest{x.hash(),{metrics},0x11840,"metrics-wrapper","metrics-state","metrics-payload",DiagnosticMode::metrics,true,true,mp,sha256(mp),true};
    ProbeDriverRequest d;d.payload_hash=sha256(dp);d.payload_record=dp;d.experiment=sha256(Bytes{'e'});d.call_va=driver_site;d.target=0x11850;
    d.context_reviewed=d.file_delivery=d.passive_io_reviewed=d.ini_controlled=d.reusable_run=true;d.delay_calls=1800;req.driver=d;
    SecondaryResizeReview review;review.scope=req.scope;review.symbols=scan;
    review.color={creation,0x11800,0x13300,1280,720,6};
    review.depth=SecondaryFormatSite{depth,0x11800,0x13304,1280,720,0x2a};
    review.binding_call=binding;review.viewport_call=viewport;review.viewport_target=0x11860;review.viewport_slot=0x13340;
    review.width=640;review.height=360;
    review.private_ownership_reviewed=review.abi_reviewed=review.layout_reviewed=review.viewport_restore_reviewed=
        review.projection_reviewed=review.screen_space_reviewed=review.sampling_consumers_reviewed=true;
    Temp t;auto input=t.path/"original.xbe",base=t.path/"baseline",trial=t.path/"trial";
    write(input,b);auto baseline=export_combined_probes(input,base,req,mock);
    auto pair=export_secondary_resize_pair(base,trial,req,review);
    require(pair.baseline.candidate==baseline.candidate&&pair.baseline.locations==pair.trial.locations&&pair.baseline.driver==pair.trial.driver&&
        pair.trial_request.surface->sites[0].width==640&&pair.trial_request.surface->sites[1].height==360&&pair.trial_request.surface->sites[0].nominal_bytes==921600&&pair.trial_request.surface->sites[1].nominal_bytes==921600&&
        pair.trial_request.driver->experiment!=d.experiment,"matched secondary instrumentation");
    auto unselected_site=std::find_if(pair.trial_request.surface->sites.begin(),pair.trial_request.surface->sites.end(),
        [&](const auto& s){return s.call_va==unselected;});
    require(unselected_site!=pair.trial_request.surface->sites.end()&&unselected_site->width==256&&
        unselected_site->height==256&&unselected_site->nominal_bytes==262144,"unselected recorder extent preserved");
    require(verify_secondary_resize_pair(base,trial,req,review).pair_id==pair.pair_id,"secondary pair reconstruction");
    auto raw=generate_secondary_resize(x,review);Xbe modified(raw.transaction.image);
    auto archive=t.path/"archive",partition=t.path/"partition";fs::create_directory(archive);fs::create_directory(partition);
    std::vector<ProbePhaseRun> runs;std::array<MemoryPhase,1> phases{MemoryPhase::gameplay};
    auto capture=[&](bool is_trial,unsigned count,bool omit_depth=false,unsigned other_count=1,
            std::uint32_t other_nominal=262144){
        auto& package=is_trial?trial:base;auto& request=is_trial?pair.trial_request:req;auto& source=is_trial?modified:x;
        auto s=create_probe_session(archive,package,request,source,config,hw);auto& contract=s.prepared.contract;
        Bytes wire(88+24+200+24+1024+4);
        put(wire,0,0x32524258);put(wire,4,2);put(wire,8,static_cast<std::uint32_t>(wire.size()));put(wire,12,2);put(wire,16,1);
        std::copy(contract.experiment.begin(),contract.experiment.end(),wire.begin()+24);
        std::copy(contract.run_id.begin(),contract.run_id.end(),wire.begin()+56);
        put(wire,88,1);put(wire,96,200);put(wire,104,1);put(wire,108,1);
        put(wire,120,1);put(wire,148,60);put(wire,268,1);put(wire,272,16384);
        auto pages=is_trial?1474u:1024u;put(wire,276,pages);put(wire,280,pages);put(wire,284,2);
        constexpr std::size_t row=312,body=336;
        put(wire,row,5);put(wire,row+8,1024);put(wire,row+16,1);put(wire,row+20,1);
        auto nominal=is_trial?921600u:3686400u;
        auto selected_count=count+(omit_depth?0u:1u);
        auto total=selected_count+other_count;
        auto known_bytes=selected_count*nominal+other_count*other_nominal;
        // Completed creates, distinct pointers and creation identities.
        put(wire,body+8,total);put(wire,body+28,total);put(wire,body+44,total);put(wire,body+48,known_bytes);put(wire,body+52,known_bytes);
        for(unsigned i=0;i<count;++i){auto off=body+64+20*i;put(wire,off,0x200000+i*4096);put(wire,off+4,nominal);put(wire,off+8,creation);put(wire,off+12,i+1);}
        if(!omit_depth){auto off=body+64+20*count;put(wire,off,0x300000);put(wire,off+4,nominal);put(wire,off+8,depth);put(wire,off+12,count+1);}
        for(unsigned i=0;i<other_count;++i){auto index=selected_count+i;auto off=body+64+20*index;
            put(wire,off,0x400000+i*4096);put(wire,off+4,other_nominal);put(wire,off+8,unselected);put(wire,off+12,index+1);}
        std::uint32_t crc=0xffffffffu;for(std::size_t i=0;i<wire.size()-4;++i){crc^=wire[i];for(unsigned k=0;k<8;++k)crc=(crc>>1)^((0u-(crc&1u))&0xedb88320u);}
        put(wire,wire.size()-4,~crc);write(partition/s.prepared.report_filename,wire);
        collect_probe_session(archive,partition,package,request,source,config,hw,contract.run_id);
        return ProbePhaseRun{contract.run_id,MemoryPhase::gameplay,is_trial,true,true};
    };
    for(bool is_trial:{false,true})for(unsigned n=0;n<2;++n)runs.push_back(capture(is_trial,1));
    auto compare=[&](bool reviewed){return compare_secondary_resize_sessions(archive,base,trial,req,x,review,config,hw,runs,phases,reviewed);};
    auto good=compare(true);require(good.retain_for_experiment&&good.matching_live_inventory&&good.sites.size()==2&&
        good.sites[0].nominal_live_saving==2764800&&good.sites[1].nominal_live_saving==2764800&&good.measurements.conservative_gain_bytes==450*4096,"archived secondary comparison");
    require(!compare(false).retain_for_experiment,"secondary local review required");
    runs.back()=capture(true,2);require(!compare(true).matching_live_inventory&&!compare(true).retain_for_experiment,"changed live inventory refused");
    runs.back()=capture(true,1,true);require(!compare(true).retain_for_experiment,"missing paired depth refused");
    // Apparent free-page gains cannot qualify when a different surface's
    // outstanding inventory changed between matched runs of the same phase.
    runs.back()=capture(true,1,false,0);auto missing_other=compare(true);
    require(!missing_other.matching_live_inventory&&!missing_other.retain_for_experiment,"missing unselected resource refused");
    runs.back()=capture(true,1,false,2);auto extra_other=compare(true);
    require(!extra_other.matching_live_inventory&&!extra_other.retain_for_experiment,"changed unselected count refused");
    runs.back()=capture(true,1,false,1,131072);auto smaller_other=compare(true);
    require(!smaller_other.matching_live_inventory&&!smaller_other.retain_for_experiment,"changed unselected bytes refused");
    runs.back()=capture(true,1);auto restored_inventory=compare(true);
    require(restored_inventory.matching_live_inventory&&restored_inventory.retain_for_experiment&&restored_inventory.sites.size()==2,
        "matching unselected inventory qualifies without added savings");
    fs::remove(trial/"pair-complete.sha256");rejects([&]{verify_secondary_resize_pair(base,trial,req,review);});
    require(load(input)==b,"secondary original unchanged");
}
void run(){
    diagnostic();
    secondary_resize_pair();
    secondary_pair();
    surface_install();
    combined_install();
    device_record_install();
    matched_arena();
    arena_install();
    lifetime_install();
    matched_pool();
    const std::vector<Component> parts{{"code",Role::code,4097},{"overlay",Role::code,2048},{"state",Role::data,7000}};
    Xbe x(source());auto result=allocate_workspace(x,parts,mock);Xbe y(result.image);
    require(y.bytes().size()==x.bytes().size()+32768&&result.receipt.code_bytes==8192,"allocation");
    auto receipt=encode_workspace_receipt(result.receipt);auto decoded=decode_workspace_receipt(y,receipt);
    require(restore_workspace(y,decoded)==source()&&decoded.components.size()==3,"receipt roundtrip");
    Bytes machine{0xb8,5,0,4,0,0xc3};
    Payload payload{"xbt_load_enabled",sha256(Bytes{'s'}),sha256(machine),machine,0,{1}};
    auto record=encode_payload(payload);
    PayloadRequest request{"code",record,sha256(record)};
    auto stage=stage_payloads(y,receipt,std::span(&request,1));
    require(stage.entries.size()==1&&stage.entries[0].second==decoded.code_va,"staged entry");
    auto staged=Xbe(stage.transaction.image);
    require(staged.entry()==x.entry()&&staged.read(decoded.code_va,6)&&
        u32(*staged.read(decoded.code_va,6),1)==decoded.code_va+5,"staged relocation");
    require(restore(staged.bytes(),stage.transaction)==result.image,"staged rollback");
    rejects([&]{stage_payloads(staged,receipt,std::span(&request,1));});
    auto wrong=request;wrong.expected_record_hash[0]^=1;
    rejects([&]{stage_payloads(y,receipt,std::span(&wrong,1));});
    wrong=request;wrong.component="state";rejects([&]{stage_payloads(y,receipt,std::span(&wrong,1));});
    wrong=request;wrong.component="overlay"; // 16-byte aligned, not 256-byte aligned
    rejects([&]{stage_payloads(y,receipt,std::span(&wrong,1));});
    auto bad=receipt;bad[80]^=1;rejects([&]{decode_workspace_receipt(y,bad);});
    bad=receipt;put(bad,84,0xffffffff);auto digest=sha256(View(bad).first(bad.size()-32));
    std::copy(digest.begin(),digest.end(),bad.end()-32);rejects([&]{decode_workspace_receipt(y,bad);});
    int calls=0;
    auto fail=[&](const Xbe& a,Role role,std::uint32_t n,std::stop_token stop){
        if(++calls==2)return Bytes(a.bytes().begin(),a.bytes().end());
        return mock(a,role,n,stop);
    };
    Temp t;auto input=t.path/"original.xbe";write(input,x.bytes());auto out=t.path/"out";
    rejects([&]{export_workspace(input,out,parts,fail);});require(calls==2&&!fs::exists(out)&&load(input)==source(),"failed second stage");
    auto exported=export_workspace(input,out,parts,mock);
    require(exported.candidate==y.hash()&&load(out/"workspace.xbtw")==receipt,"export");
    rejects([&]{export_workspace(input,out,parts,mock);});require(load(input)==source(),"no overwrite");
    std::stop_source stop;stop.request_stop();rejects([&]{allocate_workspace(x,parts,mock,32768,stop.get_token());});
    auto tight=source();put(tight,0x108,0x1000);put(tight,0x170,0x10ff0);put(tight,0x174,4);
    Xbe limited(tight);calls=0;
    rejects([&]{allocate_workspace(limited,parts,fail);});require(calls==0,"preflight before runner");
#ifdef _WIN32
    if(const auto* helper=_wgetenv(L"XBT_TEST_XPLODER")){
        auto real=export_workspace(input,t.path/"real",parts,windows_allocator(helper));
        auto candidate=Xbe::open(t.path/"real"/"storage-only.xbe");
        require(real.code_bytes==8192&&real.data_bytes==24576&&restore_workspace(candidate,real)==source(),"real pinned helper");
        std::cout<<"real XboxImageXploder integration passed\n";
    }
#endif
}
}
int main(){try{run();std::cout<<"native allocator and persistent receipt passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
