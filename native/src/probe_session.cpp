#include "xbt/probe_session.hpp"
#include <algorithm>
#include <fstream>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#else
#include <openssl/rand.h>
#endif
namespace xbt {
namespace fs=std::filesystem;
namespace {
constexpr std::size_t ini_cap=256u*1024u,report_cap=6100,manifest_cap=4096,json_cap=256u*1024u;
void require(bool b,const char* why){if(!b)throw Error(why);}
void check(std::stop_token stop){require(!stop.stop_requested(),"Probe session cancelled");}
bool eq(View a,View b){return a.size()==b.size()&&std::equal(a.begin(),a.end(),b.begin());}
bool nonzero(View v){return std::any_of(v.begin(),v.end(),[](auto b){return b!=0;});}
void directory(const fs::path& p){require(!fs::is_symlink(p)&&fs::is_directory(p),"Expected trusted local session directory");}
bool absent(const fs::path& p){return !fs::exists(p)&&!fs::is_symlink(p);}
Bytes bounded(const fs::path& p,std::size_t cap){
    require(!fs::is_symlink(p)&&fs::is_regular_file(p)&&fs::file_size(p)<=cap,"Missing or oversized session artifact");
    std::ifstream f(p,std::ios::binary);
    require(bool(f),"Session artifact open failed");
    Bytes b(cap+1);f.read(reinterpret_cast<char*>(b.data()),static_cast<std::streamsize>(b.size()));
    auto n=f.gcount();require(n>=0&&static_cast<std::size_t>(n)<=cap&&f.eof()&&!f.bad(),"Session artifact extent differs");
    b.resize(static_cast<std::size_t>(n));return b;
}
void write_new(const fs::path& p,View b){
    require(absent(p),"Session artifact already exists");
    std::ofstream f(p,std::ios::binary|std::ios::out);
    require(bool(f)&&bool(f.write(reinterpret_cast<const char*>(b.data()),static_cast<std::streamsize>(b.size()))),"Session artifact write failed");
    f.close();require(bool(f),"Session artifact close failed");
    require(eq(bounded(p,b.size()),b),"Session artifact readback differs");
}
void word(Bytes& b,std::uint32_t n){for(unsigned i=0;i<4;++i)b.push_back(static_cast<std::uint8_t>(n>>(i*8)));}
void append(Bytes& b,View v){b.insert(b.end(),v.begin(),v.end());}
void string_field(Bytes& b,const std::string& s){require(s.size()<=1024,"Session field too long");word(b,static_cast<std::uint32_t>(s.size()));b.insert(b.end(),s.begin(),s.end());}
fs::path session_path(const fs::path& root,const Sha256& run){
    directory(root);require(nonzero(View(run).first(16)),"Invalid session identity");
    // Match the report filename's 128-bit namespace so a local collision
    // cannot be silently treated as a distinct run.
    return root/probe_delivery_filename(run).substr(0,36);
}
Bytes manifest(const PreparedProbeRun& p,View base){
    auto& c=p.contract;Bytes b{'X','B','T','R','U','N',1,0};
    for(auto& h:{p.package_manifest,c.scope.source,c.candidate,sha256(base),c.scope.configuration,c.scope.hardware_profile,c.experiment,c.run_id})
        append(b,h);
    string_field(b,c.scope.relative_xbe);string_field(b,p.ini_name);string_field(b,p.report_filename);
    word(b,static_cast<std::uint32_t>(c.probes.size()));
    for(auto& v:c.probes)for(auto n:{static_cast<std::uint32_t>(v.kind),v.site,v.capacity})word(b,n);
    require(b.size()<=manifest_cap,"Session manifest too large");return b;
}
ProbeSession reopen(const fs::path& root,const fs::path& package,const CombinedProbeRequest& req,
    const Xbe& original,View base,View hardware,const Sha256& run,const Limits& limits,std::stop_token stop,bool sealed){
    check(stop);
    auto dir=session_path(root,run);directory(dir);
    auto p=prepare_combined_run(package,req,original,base,hardware,run,limits,stop);
    auto m=manifest(p,base);
    require(eq(bounded(dir/"run.xbts",manifest_cap),m)&&eq(bounded(dir/p.ini_name,ini_cap),p.ini),"Prepared session differs");
    if(sealed)require(eq(bounded(dir/"prepared.sha256",32),sha256(m)),"Unsealed or damaged session preparation");
    check(stop);return {dir,std::move(p)};
}
ProbeReport decoded(View raw,const PreparedProbeRun& p){
    auto r=decode_probe_report(raw,p.contract);require(r.mailbox_report&&r.sequence==1,"Unexpected reusable report format or sequence");return r;
}
Bytes json(const ProbeReport& r){
    auto s=probe_report_json(r);s+='\n';require(s.size()<=json_cap,"Session JSON too large");return Bytes(s.begin(),s.end());
}
Bytes collection_manifest(const ProbeSession& s,View raw,View readable){
    Bytes b{'X','B','T','C','A','P',1,0};
    for(auto& h:{sha256(bounded(s.directory/"run.xbts",manifest_cap)),sha256(raw),sha256(readable)})append(b,h);
    return b;
}
ProbeReport collected(const ProbeSession& s,bool sealed){
    auto dir=s.directory/"collected";directory(dir);
    auto raw=bounded(dir/"private.xbr",report_cap);auto r=decoded(raw,s.prepared);
    auto j=json(r);require(eq(bounded(dir/"report.json",json_cap),j),"Collected JSON differs");
    auto m=collection_manifest(s,raw,j);
    require(eq(bounded(dir/"capture.xbtc",manifest_cap),m),"Collected manifest differs");
    if(sealed)require(eq(bounded(dir/"complete.sha256",32),sha256(m)),"Unsealed or damaged collection");
    return r;
}
ProbeReport archive_report(const ProbeSession&,View,std::stop_token);
}
Sha256 new_probe_run_id(){
    Sha256 id{};
#ifdef _WIN32
    require(BCryptGenRandom(nullptr,id.data(),static_cast<ULONG>(id.size()),BCRYPT_USE_SYSTEM_PREFERRED_RNG)>=0,"OS run ID generation failed");
#else
    require(RAND_bytes(id.data(),static_cast<int>(id.size()))==1,"OS run ID generation failed");
#endif
    require(nonzero(View(id).first(16)),"OS returned invalid run ID");return id;
}
ProbeSession create_probe_session(const fs::path& root,const fs::path& package,const CombinedProbeRequest& req,
    const Xbe& original,View base,View hardware,const Limits& limits,std::stop_token stop){
    check(stop);directory(root);auto run=new_probe_run_id();
    auto p=prepare_combined_run(package,req,original,base,hardware,run,limits,stop);
    auto dir=session_path(root,run);auto m=manifest(p,base);
    check(stop);require(absent(dir)&&fs::create_directory(dir),"Session identity collision or directory failure");
    write_new(dir/p.ini_name,p.ini);write_new(dir/"run.xbts",m);
    auto s=reopen(root,package,req,original,base,hardware,run,limits,stop,false);
    check(stop);write_new(dir/"prepared.sha256",sha256(m));return s;
}
ProbeSession verify_probe_session(const fs::path& root,const fs::path& package,const CombinedProbeRequest& req,
    const Xbe& original,View base,View hardware,const Sha256& run,const Limits& limits,std::stop_token stop){
    return reopen(root,package,req,original,base,hardware,run,limits,stop,true);
}
ProbeReport collect_probe_session(const fs::path& root,const fs::path& partition,const fs::path& package,const CombinedProbeRequest& req,
    const Xbe& original,View base,View hardware,const Sha256& run,const Limits& limits,std::stop_token stop){
    auto s=verify_probe_session(root,package,req,original,base,hardware,run,limits,stop);
    directory(partition);check(stop);
    auto raw=bounded(partition/s.prepared.report_filename,report_cap);
    return archive_report(s,raw,stop);
}
ProbeReport collect_probe_session_ftp(const fs::path& root,const ProbeFtpEndpoint& endpoint,const fs::path& package,const CombinedProbeRequest& req,
    const Xbe& original,View base,View hardware,const Sha256& run,const Limits& limits,std::stop_token stop,const FtpConnect& connector){
    auto s=verify_probe_session(root,package,req,original,base,hardware,run,limits,stop);
    auto raw=ftp_probe_report(endpoint,run,stop,connector);check(stop);
    return archive_report(s,raw,stop);
}
namespace {
ProbeReport archive_report(const ProbeSession& s,View raw,std::stop_token stop){
    auto r=decoded(raw,s.prepared);
    auto dir=s.directory/"collected";
    if(!absent(dir)){
        auto existing=collected(s,true);
        require(existing.report_hash==r.report_hash&&eq(bounded(dir/"private.xbr",report_cap),raw),"Conflicting evidence for collected run");
        check(stop);return existing;
    }
    auto j=json(r),m=collection_manifest(s,raw,j);
    check(stop);require(fs::create_directory(dir),"Collection directory already exists");
    write_new(dir/"private.xbr",raw);write_new(dir/"report.json",j);write_new(dir/"capture.xbtc",m);
    auto saved=collected(s,false);require(saved.report_hash==r.report_hash,"Collection readback differs");
    check(stop);write_new(dir/"complete.sha256",sha256(m));return saved;
}
}
ProbeFtpStage stage_probe_session_ftp(const fs::path& root,const ProbeFtpEndpoint& endpoint,std::string_view game_root,
    const fs::path& package,const CombinedProbeRequest& req,const Xbe& original,View base,View hardware,
    const Sha256& run,const Limits& limits,std::stop_token stop,const FtpConnect& connector){
    auto s=verify_probe_session(root,package,req,original,base,hardware,run,limits,stop);
    auto candidate=bounded(package/"default.xbe",32u*1024u*1024u);
    require(sha256(candidate)==s.prepared.contract.candidate,"Staging candidate differs");
    auto dir=s.directory/"staging";require(absent(dir),"Staging already attempted; preserve evidence");
    auto result=ftp_stage_probe(endpoint,game_root,req.scope.relative_xbe,s.prepared.ini_name,run,
        original.bytes(),candidate,s.prepared.ini,[&](View remote){
            check(stop);require(fs::create_directory(dir),"Staging backup directory exists");
            write_new(dir/"previous.xbe",remote);
            Bytes m{'X','B','T','S','T','G',1,0};
            append(m,sha256(bounded(s.directory/"run.xbts",manifest_cap)));
            append(m,sha256(remote));append(m,s.prepared.contract.candidate);append(m,s.prepared.contract.scope.configuration);
            string_field(m,endpoint.host);word(m,endpoint.port);string_field(m,std::string(game_root));
            string_field(m,req.scope.relative_xbe);string_field(m,s.prepared.ini_name);
            string_field(m,probe_delivery_filename(run).substr(0,36));
            write_new(dir/"intent.xbtd",m);
            check(stop);
        },stop,connector);
    auto m=bounded(dir/"intent.xbtd",manifest_cap);
    require(sha256(bounded(dir/"previous.xbe",32u*1024u*1024u))==result.previous_xbe&&
        result.candidate==s.prepared.contract.candidate&&result.configuration==s.prepared.contract.scope.configuration,"Stage evidence differs");
    std::string receipt="{\"staged\":true,\"activated\":false,\"remote_directory\":"+json_string(result.remote_directory)+
        ",\"previous_xbe\":\""+hex(result.previous_xbe)+"\",\"candidate\":\""+hex(result.candidate)+
        "\",\"configuration\":\""+hex(result.configuration)+"\"}";
    Bytes b(receipt.begin(),receipt.end());write_new(dir/"stage.json",b);
    append(m,sha256(b));check(stop);write_new(dir/"staged.sha256",sha256(m));return result;
}
ProbeReport verify_collected_probe_session(const fs::path& root,const fs::path& package,const CombinedProbeRequest& req,
    const Xbe& original,View base,View hardware,const Sha256& run,const Limits& limits,std::stop_token stop){
    auto s=verify_probe_session(root,package,req,original,base,hardware,run,limits,stop);
    auto r=collected(s,true);check(stop);return r;
}
namespace {
struct ActivationArtifacts{
    ProbeSession s;Bytes previous,candidate,intent;fs::path directory;
};
ActivationArtifacts activation_artifacts(const fs::path& root,const ProbeFtpEndpoint& endpoint,std::string_view game,
        const fs::path& package,const CombinedProbeRequest& req,const Xbe& original,View base,View hardware,
        const Sha256& run,std::optional<View> prior,const Limits& limits,std::stop_token stop){
    auto s=verify_probe_session(root,package,req,original,base,hardware,run,limits,stop);
    auto staging=s.directory/"staging";directory(staging);
    auto previous=bounded(staging/"previous.xbe",32u*1024u*1024u);
    auto candidate=bounded(package/"default.xbe",32u*1024u*1024u);
    auto previous_hash=sha256(previous);
    require((previous_hash==original.hash()||previous_hash==s.prepared.contract.candidate)&&
        sha256(candidate)==s.prepared.contract.candidate,"Activation executable lineage differs");
    auto folder=probe_delivery_filename(run).substr(0,36);
    Bytes m{'X','B','T','S','T','G',1,0};
    append(m,sha256(bounded(s.directory/"run.xbts",manifest_cap)));
    append(m,previous_hash);append(m,s.prepared.contract.candidate);append(m,s.prepared.contract.scope.configuration);
    string_field(m,endpoint.host);word(m,endpoint.port);string_field(m,std::string(game));
    string_field(m,req.scope.relative_xbe);string_field(m,s.prepared.ini_name);string_field(m,folder);
    require(eq(bounded(staging/"intent.xbtd",manifest_cap),m),"Stage intent differs");
    auto remote=std::string(game)+"/XBETune Library/"+folder;
    std::string receipt="{\"staged\":true,\"activated\":false,\"remote_directory\":"+json_string(remote)+
        ",\"previous_xbe\":\""+hex(previous_hash)+"\",\"candidate\":\""+hex(s.prepared.contract.candidate)+
        "\",\"configuration\":\""+hex(s.prepared.contract.scope.configuration)+"\"}";
    Bytes b(receipt.begin(),receipt.end());require(eq(bounded(staging/"stage.json",manifest_cap),b),"Stage receipt differs");
    append(m,sha256(b));auto seal=sha256(m);
    require(eq(bounded(staging/"staged.sha256",32),seal),"Stage not verified");
    require(!prior||prior->size()<=ini_cap,"Previous INI exceeds budget");
    Bytes intent{'X','B','T','A','C','T',1,0};append(intent,seal);word(intent,prior?1u:0u);
    append(intent,prior?sha256(*prior):Sha256{});
    auto dir=s.directory/"activation";
    return {std::move(s),std::move(previous),std::move(candidate),std::move(intent),dir};
}
void verify_activation(const ActivationArtifacts& a,std::optional<View> prior){
    directory(a.directory);
    require(eq(bounded(a.directory/"intent.xbta",manifest_cap),a.intent)&&
        eq(bounded(a.directory/"ready.sha256",32),sha256(a.intent)),"Activation recovery intent differs");
    if(prior)require(eq(bounded(a.directory/"previous.ini",ini_cap),*prior),"Previous INI backup differs");
    else require(absent(a.directory/"previous.ini"),"Unexpected previous INI backup");
}
}
ProbeActivationResult activate_probe_session_ftp(const fs::path& root,const ProbeFtpEndpoint& endpoint,std::string_view game,
        const fs::path& package,const CombinedProbeRequest& req,const Xbe& original,View base,View hardware,
        const Sha256& run,std::optional<View> prior,const ProbeActivationReview& review,const Limits& limits,
        std::stop_token stop,const FtpConnect& connector){
    auto a=activation_artifacts(root,endpoint,game,package,req,original,base,hardware,run,prior,limits,stop);
    require(absent(a.directory),"Activation already attempted; inspect or restore");
    auto result=ftp_activate_probe(endpoint,game,req.scope.relative_xbe,a.s.prepared.ini_name,run,
        a.previous,a.candidate,prior,a.s.prepared.ini,review,[&]{
            check(stop);require(fs::create_directory(a.directory),"Activation intent already exists");
            if(prior)write_new(a.directory/"previous.ini",*prior);
            write_new(a.directory/"intent.xbta",a.intent);check(stop);
            write_new(a.directory/"ready.sha256",sha256(a.intent));verify_activation(a,prior);
        },stop,connector);
    Bytes done=a.intent;word(done,result.xbe_changed?1u:0u);word(done,result.ini_changed?1u:0u);
    check(stop);write_new(a.directory/"activated.sha256",sha256(done));return result;
}
void restore_probe_session_ftp(const fs::path& root,const ProbeFtpEndpoint& endpoint,std::string_view game,
        const fs::path& package,const CombinedProbeRequest& req,const Xbe& original,View base,View hardware,
        const Sha256& run,std::optional<View> prior,const ProbeActivationReview& review,const Limits& limits,
        std::stop_token stop,const FtpConnect& connector){
    auto a=activation_artifacts(root,endpoint,game,package,req,original,base,hardware,run,prior,limits,stop);
    verify_activation(a,prior);
    ftp_restore_probe(endpoint,game,req.scope.relative_xbe,a.s.prepared.ini_name,run,
        a.previous,a.candidate,prior,a.s.prepared.ini,review,stop,connector);
    Bytes done=a.intent;done.push_back(0x52);auto seal=sha256(done);check(stop);
    auto receipt=a.directory/"restored.sha256";
    if(absent(receipt))write_new(receipt,seal);
    else require(eq(bounded(receipt,32),seal),"Rollback receipt differs");
}
}
