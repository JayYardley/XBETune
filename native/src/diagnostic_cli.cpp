#include "xbt/presentation.hpp"
#include "xbt/monitor.hpp"
#include "xbt/lifetime_install.hpp"
#include "xbt/device_export.hpp"
#include <algorithm>
#include <iostream>
namespace xbt {
namespace {
Sha256 parse_digest(const std::string& s){
    if(s.size()!=64)throw Error("Expected 64 hexadecimal SHA-256 characters");
    auto nibble=[](char c)->unsigned{
        if(c>='0'&&c<='9')return static_cast<unsigned>(c-'0');
        if(c>='a'&&c<='f')return static_cast<unsigned>(c-'a'+10);
        if(c>='A'&&c<='F')return static_cast<unsigned>(c-'A'+10);
        throw Error("Invalid SHA-256 digit");
    };
    Sha256 h{};for(std::size_t i=0;i<h.size();++i)h[i]=static_cast<std::uint8_t>((nibble(s[2*i])<<4)|nibble(s[2*i+1]));
    return h;
}
DiagnosticRequest reviewed_request(const std::filesystem::path& original,const std::filesystem::path& symbols){
    auto x=Xbe::open(original);auto scan=windows_symbol_scan(x,symbols);
    auto r=discover_presentation(x,scan);
    if(r.cancelled||r.leads.size()!=1||!r.blockers.empty())throw Error("No unique unblocked presentation lead");
    DiagnosticRequest req;req.original_source=x.hash();req.original_target=r.leads[0].target;req.calls=r.leads[0].calls;
    req.wrapper_component="counter-code";req.state_component="counter-state";req.reviewed=true;return req;
}
void enable_metrics(DiagnosticRequest& req,const std::filesystem::path& payload,const std::string& hash){
    if(std::filesystem::is_symlink(payload)||!std::filesystem::is_regular_file(payload)||std::filesystem::file_size(payload)>65536)
        throw Error("Missing or oversized trusted metrics payload");
    req.expected_record_hash=parse_digest(hash);req.payload_record=load(payload);
    if(req.payload_record.size()>65536||sha256(req.payload_record)!=req.expected_record_hash)throw Error("Trusted metrics payload hash differs");
    req.mode=DiagnosticMode::metrics;req.payload_component="metrics-payload";req.fx_context_reviewed=true;
}
}
// Explicitly reviewed local CLI; no arbitrary memory address or command input.
std::optional<int> diagnostic_cli(const std::vector<std::filesystem::path>& a){
    if(a.size()<2)return {};
    if(a[1]=="lifetime-test"||a[1]=="capture-lifetime"||a[1]=="ledger-test"||a[1]=="capture-ledger"){
        bool capture=a[1]=="capture-lifetime"||a[1]=="capture-ledger";
        bool ledger=a[1]=="ledger-test"||a[1]=="capture-ledger";
        if((!capture&&(a.size()!=8||a[7]!="--reviewed-abi"))||(capture&&(a.size()!=9||a[8]!="--reviewed-abi")))
            throw Error("Usage: lifetime-test original.xbe new-directory allocator.exe payload.xbtp sha256 --reviewed-abi; capture-lifetime original.xbe directory local-ip console-path payload.xbtp sha256 --reviewed-abi");
        auto x=Xbe::open(a[2]);auto payload=a[capture?6:5];
        if(std::filesystem::is_symlink(payload)||!std::filesystem::is_regular_file(payload)||std::filesystem::file_size(payload)>65536)
            throw Error("Missing trusted lifetime payload");
        LifetimeRequest req{x.hash(),parse_digest(a[capture?7:6].string()),load(payload),true,ledger};
        if(capture){
            auto host=a[4].string();if(!local_ipv4(host))throw Error("Explicit local IPv4 required");
            auto m=Monitor::connect(host);auto proof=capture_lifetime_recorder(m,a[3],req,a[5].string());
            std::cout<<lifetime_capture_json(proof)<<'\n';return (ledger?(proof.ledger&&proof.ledger->usable):proof.snapshot.usable)?0:3;
        }
        auto result=export_lifetime_recorder(a[2],a[3],req,windows_allocator(a[4]));
        std::cout<<"{\"candidate_sha256\":\""<<hex(result.candidate)<<"\",\"hook_count\":"<<result.hook_count<<",\"guest_verified\":false}\n";
        return 0;
    }
    if(a[1]=="device-test"||a[1]=="capture-device"){
        bool capture=a[1]=="capture-device";
        auto flags=capture?9u:8u;
        if(a.size()!=flags+1||a[flags]!="--reviewed-device-abi-prefix-context")
            throw Error("Usage: device-test original.xbe directory allocator.exe symbols.exe payload.xbtp sha256 --reviewed-device-abi-prefix-context; capture-device original.xbe directory symbols.exe local-ip console-path payload.xbtp sha256 --reviewed-device-abi-prefix-context");
        auto x=Xbe::open(a[2]);auto scan=windows_symbol_scan(x,a[capture?4:5]);auto path=a[capture?7:6];
        if(std::filesystem::is_symlink(path)||!std::filesystem::is_regular_file(path)||std::filesystem::file_size(path)>65536)
            throw Error("Missing trusted device payload");
        DeviceRecordRequest req{std::move(scan),parse_digest(a[capture?8:7].string()),load(path),true,true,true};
        if(capture){
            auto host=a[5].string();if(!local_ipv4(host))throw Error("Explicit local IPv4 required");
            auto m=Monitor::connect(host);auto result=capture_device_recorder(m,a[3],req,a[6].string());
            std::cout<<device_capture_json(result)<<'\n';
            return std::any_of(result.observations.begin(),result.observations.end(),[](auto& o){return o.snapshot.usable;})?0:3;
        }
        auto result=export_device_recorder(a[2],a[3],req,windows_allocator(a[4]));
        std::cout<<"{\"candidate_sha256\":\""<<hex(result.candidate)<<"\",\"experiment_sha256\":\""<<hex(result.experiment)
            <<"\",\"hook_count\":"<<result.hook_count<<",\"guest_verified\":false}\n";
        return 0;
    }
    if(a[1]=="metrics-test"){
        if(a.size()!=10||a[8]!="--reviewed-experiment"||a[9]!="--reviewed-fx-context")
            throw Error("Usage: metrics-test original.xbe new-directory allocator.exe symbols.exe payload.xbtp sha256 --reviewed-experiment --reviewed-fx-context");
        auto req=reviewed_request(a[2],a[5]);enable_metrics(req,a[6],a[7].string());
        auto r=export_diagnostic(a[2],a[3],req,windows_allocator(a[4]));
        std::cout<<"{\"candidate_sha256\":\""<<hex(r.candidate)<<"\",\"state_va\":"<<r.state_va<<",\"guest_verified\":false}\n";
        return 0;
    }
    if(a[1]=="capture-counter"||a[1]=="capture-metrics"){
        bool metrics=a[1]=="capture-metrics";
        if((!metrics&&(a.size()!=8||a[7]!="--reviewed-experiment"))||
           (metrics&&(a.size()!=11||a[9]!="--reviewed-experiment"||a[10]!="--reviewed-fx-context")))
            throw Error("Usage: capture-counter original.xbe directory symbols.exe local-ip console-path --reviewed-experiment; capture-metrics adds payload.xbtp sha256 before review flags and requires --reviewed-fx-context");
        auto req=reviewed_request(a[2],a[4]);
        if(metrics)enable_metrics(req,a[7],a[8].string());
        auto host=a[5].string(),path=a[6].string();
        if(!local_ipv4(host))throw Error("Explicit local IPv4 required");
        console_path(path);
        auto m=Monitor::connect(host);
        auto proof=capture_diagnostic(m,a[3],req,path);
        std::cout<<capture_json(proof)<<'\n';
        return proof.coherent?0:3;
    }
    return {};
}
}
