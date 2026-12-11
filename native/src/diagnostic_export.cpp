#include "xbt/presentation.hpp"
#include <fstream>
#include <sstream>
namespace xbt {
namespace fs=std::filesystem;
namespace {
void require(bool b,const char* why){if(!b)throw Error(why);}
void write(const fs::path& p,View data){
    std::ofstream f(p,std::ios::binary|std::ios::trunc);
    if(!f||!f.write(reinterpret_cast<const char*>(data.data()),static_cast<std::streamsize>(data.size())))throw Error("Diagnostic export write failed");
    f.close();require(bool(f),"Diagnostic export close failed");
}
struct Dir{
    fs::path path;bool keep=false;
    explicit Dir(fs::path p):path(std::move(p)){require(fs::create_directory(path),"Choose a new diagnostic directory");}
    ~Dir(){if(!keep){std::error_code e;fs::remove_all(path,e);}}
};
Bytes local(const fs::path& p,std::size_t cap){
    require(!fs::is_symlink(p)&&fs::is_regular_file(p)&&fs::file_size(p)<=cap,"Diagnostic artifact absent or oversized");
    auto b=load(p);require(b.size()<=cap,"Diagnostic artifact changed");return b;
}
}
DiagnosticExport verify_diagnostic_export(const fs::path& dir){
    auto candidate=Xbe(local(dir/"default.xbe",max_file));
    auto journal=decode_journal(local(dir/"diagnostic.xbtj",34u*1024u*1024u));
    Xbe storage(restore(candidate.bytes(),journal));
    auto receipt=decode_workspace_receipt(storage,local(dir/"workspace.xbtw",96u*1024u));
    return {receipt.source,storage.hash(),candidate.hash(),0,0};
}
DiagnosticExport export_diagnostic(const fs::path& path,const fs::path& output,const DiagnosticRequest& req,
    const AllocationRunner& runner,const Limits& limits,std::stop_token stop){
    require(!fs::exists(output)&&!fs::is_symlink(output),"Choose a new diagnostic output directory");
    Xbe original=Xbe::open(path);
    require(original.hash()==req.original_source&&req.reviewed&&!stop.stop_requested(),"Diagnostic review or source differs");
    std::vector<Component> parts{{req.wrapper_component,Role::code,256},{req.state_component,Role::data,metrics_state_bytes}};
    if(req.mode==DiagnosticMode::metrics){
        require(req.payload_record.size()<=65536&&sha256(req.payload_record)==req.expected_record_hash,"Metrics payload identity differs");
        auto p=decode_payload(req.payload_record);parts.push_back({req.payload_component,Role::code,static_cast<std::uint32_t>(p.code.size())});
    }
    auto allocation=allocate_workspace(original,parts,runner,32768,stop);
    auto receipt=encode_workspace_receipt(allocation.receipt);
    Xbe storage(std::move(allocation.image));
    auto result=install_diagnostic(storage,receipt,req,limits,stop);
    require(!stop.stop_requested()&&sha256(load(path))==original.hash(),"Source changed or export cancelled");
    Dir dir(output);
    write(dir.path/"default.xbe",result.transaction.image);
    write(dir.path/"diagnostic.xbtj",encode_journal(result.transaction));
    write(dir.path/"workspace.xbtw",receipt);
    auto checked=verify_diagnostic_export(dir.path);
    require(checked.source==original.hash()&&checked.workspace==storage.hash()&&checked.candidate==result.transaction.candidate,
        "Diagnostic artifact readback differs");
    std::ostringstream m;m<<"{\"schema\":\"xbetune-native-diagnostic-export-v1\",\"source_sha256\":\""<<hex(checked.source)
        <<"\",\"storage_sha256\":\""<<hex(checked.workspace)<<"\",\"candidate_sha256\":\""<<hex(checked.candidate)
        <<"\",\"mode\":\""<<(req.mode==DiagnosticMode::counter?"counter":"metrics")<<"\",\"state_va\":"<<result.state_va
        <<",\"state_bytes\":"<<result.state_bytes<<",\"wrapper_va\":"<<result.wrapper_va<<",\"original_target\":"<<result.original_target
        <<",\"calls\":[";
    bool first=true;for(auto c:result.calls){if(!first)m<<',';first=false;m<<c;}
    m<<"],\"guest_verified\":false,\"presentation_verified\":false}\n";
    auto manifest=m.str();write(dir.path/"diagnostic.json",View(reinterpret_cast<const std::uint8_t*>(manifest.data()),manifest.size()));
    require(!stop.stop_requested()&&sha256(load(path))==original.hash(),"Source changed or export cancelled");
    dir.keep=true;checked.state_va=result.state_va;checked.state_bytes=result.state_bytes;return checked;
}
}
