#include "xbt/device_export.hpp"
#include <algorithm>
#include <fstream>
#include <sstream>
namespace xbt {
namespace fs=std::filesystem;
namespace {
void require(bool b,const char* msg){if(!b)throw Error(msg);}
bool eq(View a,View b){return a.size()==b.size()&&std::equal(a.begin(),a.end(),b.begin());}
void check(std::stop_token s){require(!s.stop_requested(),"Device export cancelled");}
constexpr std::size_t image_cap=32u*1024u*1024u,journal_cap=34u*1024u*1024u,receipt_cap=96u*1024u,manifest_cap=4096;
void word(Bytes& b,std::uint32_t n){for(unsigned i=0;i<4;++i)b.push_back(static_cast<std::uint8_t>(n>>(8*i)));}
Bytes read(const fs::path& p,std::size_t cap){
    require(!fs::is_symlink(p)&&fs::is_regular_file(p)&&fs::file_size(p)<=cap,"Missing or oversized device artifact");
    auto b=load(p);require(b.size()<=cap,"Device artifact changed");return b;
}
void write(const fs::path& p,View b){
    require(!fs::exists(p)&&!fs::is_symlink(p),"Device artifact exists");
    std::ofstream f(p,std::ios::binary|std::ios::out);
    require(bool(f)&&bool(f.write(reinterpret_cast<const char*>(b.data()),static_cast<std::streamsize>(b.size()))),"Device artifact write failed");
    f.close();require(bool(f),"Device artifact close failed");
}
Sha256 scan_identity(const SymbolScan& scan){
    require(scan.symbols.size()<=65536,"Device symbol count exceeds budget");
    Bytes b{'X','B','T','S','Y','M',1};
    b.insert(b.end(),scan.source.begin(),scan.source.end());b.insert(b.end(),scan.helper.begin(),scan.helper.end());
    word(b,static_cast<std::uint32_t>(scan.symbols.size()));
    for(auto& s:scan.symbols){
        require(s.library.size()<=32&&s.name.size()<=512&&b.size()<=8u*1024u*1024u,"Device symbol identity exceeds budget");
        word(b,s.va);word(b,s.build);
        word(b,static_cast<std::uint32_t>(s.library.size()));b.insert(b.end(),s.library.begin(),s.library.end());
        word(b,static_cast<std::uint32_t>(s.name.size()));b.insert(b.end(),s.name.begin(),s.name.end());
    }
    return sha256(b);
}
Bytes manifest(const DeviceRecordInstall& r,const DeviceRecordRequest& req,View receipt,View journal){
    Bytes b{'X','B','T','D','E','V','R',static_cast<std::uint8_t>(req.retained?3:req.mailbox?2:1)};
    for(auto& hash:{r.original,r.transaction.source,r.transaction.candidate,req.payload_hash,
        scan_identity(req.symbols),sha256(receipt),sha256(journal)})b.insert(b.end(),hash.begin(),hash.end());
    word(b,r.payload_entry);word(b,static_cast<std::uint32_t>(r.hooks.size()));
    for(auto& h:r.hooks){for(auto v:{h.call_va,h.target,h.wrapper_va,h.state_va,h.argc,h.parameter_index})word(b,v);
        if(req.mailbox)word(b,h.mailbox_va);}
    return b;
}
DeviceExport identity(const DeviceRecordInstall& r,View m){
    DeviceExport out{r.original,r.transaction.candidate,sha256(m),r.hooks.size(),{}};
    for(auto& h:r.hooks)if(h.mailbox_va)out.mailbox_vas.push_back(h.mailbox_va);return out;
}
struct Rebuilt {DeviceRecordInstall install;DeviceExport id;};
Rebuilt rebuild(const fs::path& dir,const DeviceRecordRequest& req,const Limits& limits,std::stop_token stop,bool sealed=true){
    check(stop);require(!fs::is_symlink(dir)&&fs::is_directory(dir),"Invalid device experiment directory");
    auto m=read(dir/"device.xbtd",manifest_cap);
    if(sealed)require(eq(read(dir/"complete.sha256",32),sha256(m)),"Incomplete device export");
    auto candidate=read(dir/"default.xbe",image_cap),j=read(dir/"device.xbtj",journal_cap),receipt=read(dir/"workspace.xbtw",receipt_cap);
    Xbe storage(restore(candidate,decode_journal(j)));
    auto r=install_device_recorder(storage,receipt,req,limits,stop);
    require(eq(r.transaction.image,candidate)&&eq(encode_journal(r.transaction),j)&&eq(manifest(r,req,receipt,j),m),"Device reconstruction differs");
    auto id=identity(r,m);check(stop);return {std::move(r),id};
}
std::string folded(std::string s){for(auto& c:s)if(c>='A'&&c<='Z')c=static_cast<char>(c+32);return s;}
}
DeviceExport export_device_recorder(const fs::path& source,const fs::path& dir,const DeviceRecordRequest& req,
        const AllocationRunner& runner,const Limits& limits,std::stop_token stop){
    check(stop);Xbe original=Xbe::open(source);
    require(original.hash()==req.symbols.source&&original.bytes().size()<=image_cap,"Device source differs or exceeds budget");
    require(!fs::exists(dir)&&!fs::is_symlink(dir),"Choose fresh device directory");
    auto allocation=allocate_workspace(original,device_record_components(req),runner,32768,stop);
    auto receipt=encode_workspace_receipt(allocation.receipt);
    auto r=install_device_recorder(Xbe(std::move(allocation.image)),receipt,req,limits,stop);
    auto j=encode_journal(r.transaction),m=manifest(r,req,receipt,j);
    require(r.transaction.image.size()<=image_cap&&j.size()<=journal_cap&&receipt.size()<=receipt_cap&&m.size()<=manifest_cap,"Device export exceeds budget");
    check(stop);require(fs::create_directory(dir),"Choose fresh device directory");
    write(dir/"default.xbe",r.transaction.image);write(dir/"device.xbtj",j);write(dir/"workspace.xbtw",receipt);write(dir/"device.xbtd",m);
    auto verified=rebuild(dir,req,limits,stop,false);
    require(eq(verified.install.transaction.image,r.transaction.image)&&verified.id.experiment==sha256(m)&&Xbe::open(source).hash()==original.hash(),"Device export readback differs");
    check(stop);write(dir/"complete.sha256",sha256(m));return verified.id;
}
DeviceExport verify_device_recorder(const fs::path& dir,const DeviceRecordRequest& req,const Limits& limits,std::stop_token stop){
    return rebuild(dir,req,limits,stop).id;
}
DeviceOutcome classify_device_result(const DeviceSnapshot& s,bool reviewed){
    if(!s.coherent||s.faults||s.completed>s.started||s.started-s.completed>1)return DeviceOutcome::invalid;
    if(!s.usable){
        if(!s.started&&!s.completed&&s.reason=="No device call observed")return DeviceOutcome::unobserved;
        return DeviceOutcome::invalid;
    }
    if(!s.started)return DeviceOutcome::invalid;
    if(s.pending)return !s.result&&s.started-s.completed==1?DeviceOutcome::pending:DeviceOutcome::invalid;
    if(!s.result||s.completed!=s.started)return DeviceOutcome::invalid;
    if(!reviewed)return DeviceOutcome::raw_return;
    auto v=*s.result;
    if(!(v&0x80000000u))return DeviceOutcome::returned_success;
    if(v==0x8007000eu||v==0x8876017cu)return DeviceOutcome::reported_memory_failure;
    if(v==0x80070057u||v==0x8876086cu)return DeviceOutcome::reported_invalid_request;
    return DeviceOutcome::other_failure;
}
const char* device_outcome_name(DeviceOutcome o) noexcept{
    switch(o){
    case DeviceOutcome::unobserved:return "unobserved";
    case DeviceOutcome::invalid:return "invalid";
    case DeviceOutcome::pending:return "pending";
    case DeviceOutcome::raw_return:return "raw_return";
    case DeviceOutcome::returned_success:return "reported_success";
    case DeviceOutcome::reported_memory_failure:return "reported_memory_failure";
    case DeviceOutcome::reported_invalid_request:return "reported_invalid_request";
    case DeviceOutcome::other_failure:return "other_failure";
    }
    return "invalid";
}
DeviceCapture capture_device_recorder(Monitor& monitor,const fs::path& dir,const DeviceRecordRequest& req,
        std::string_view path,const Limits& limits,std::stop_token stop){
    require(!req.mailbox,"Mailbox mode requires retail report delivery, not legacy capture");
    auto r=rebuild(dir,req,limits,stop);Xbe candidate(r.install.transaction.image);
    auto expected=folded(console_path(path));auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(120);
    auto budget=[&]{check(stop);require(std::chrono::steady_clock::now()<deadline,"Device capture deadline exceeded");};
    auto running=monitor.running_image();require(folded(running)==expected,"Running device title differs");
    auto regions=monitor.regions();
    auto title=[&]{budget();require(folded(monitor.running_image())==expected,"Running device title changed");};
    auto memory=[&](std::uint32_t va,std::size_t n){
        Bytes b;for(std::size_t i=0;i<n;i+=64){
            budget();auto v=monitor.memory(va+static_cast<std::uint32_t>(i),std::min<std::size_t>(64,n-i),regions);b.insert(b.end(),v.begin(),v.end());
        }return b;
    };
    auto signatures=[&]{
        title();for(auto& c:r.install.transaction.journal){
            if(c.offset<candidate.headers())continue;
            auto va=candidate.address(c.offset,c.after.size());
            require(va&&candidate.section(*va)&&candidate.section(*va)->executable()&&eq(memory(*va,c.after.size()),c.after),"Live device code differs");
        }title();
    };
    budget();require(monitor.running_hash(running,candidate.bytes().size())==candidate.hash(),"Device backing identity differs");
    signatures();
    // Two complete sweeps, not one per-site interleaving. A changing slot
    // becomes unusable; different slots are not an atomic global snapshot.
    std::vector<Bytes> first,second;
    for(auto& h:r.install.hooks)first.push_back(memory(h.state_va,device_record_bytes));
    for(auto& h:r.install.hooks)second.push_back(memory(h.state_va,device_record_bytes));
    signatures();budget();require(monitor.running_hash(running,candidate.bytes().size())==candidate.hash(),"Device backing identity changed");signatures();
    DeviceCapture out;out.identity=r.id;
    for(std::size_t i=0;i<r.install.hooks.size();++i){
        auto& h=r.install.hooks[i];out.observations.push_back({h.call_va,h.target,decode_device_record(first[i],second[i])});
    }
    return out;
}
std::string device_capture_json(const DeviceCapture& c,bool reviewed){
    std::ostringstream o;o<<"{\"schema\":\"xbetune-native-device-capture-v1\",\"source_sha256\":\""<<hex(c.identity.source)
        <<"\",\"candidate_sha256\":\""<<hex(c.identity.candidate)<<"\",\"experiment_sha256\":\""<<hex(c.identity.experiment)
        <<"\",\"hresult_reviewed\":"<<(reviewed?"true":"false")<<",\"guest_verified\":false,\"failure_cause_verified\":false,\"automatic_fallback_authorized\":false,\"observations\":[";
    bool comma=false;for(auto& s:c.observations){
        if(comma)o<<',';
        comma=true;o<<"{\"call_va\":"<<s.call_va<<",\"target\":"<<s.target<<",\"outcome\":"<<json_string(device_outcome_name(classify_device_result(s.snapshot,reviewed)))
            <<",\"record\":"<<device_record_json(s.snapshot)<<'}';
    }o<<"]}";return o.str();
}
}
