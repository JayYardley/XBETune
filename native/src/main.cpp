#include "xbt/core.hpp"
#include "xbt/analysis.hpp"
#include "xbt/cache.hpp"
#include "xbt/research.hpp"
#include "xbt/heap_discovery.hpp"
#include "xbt/arena.hpp"
#include "xbt/arena_dependency.hpp"
#include "xbt/graphics.hpp"
#include "xbt/device_request.hpp"
#include "xbt/companion.hpp"
#include "xbt/allocator.hpp"
#include "xbt/presentation.hpp"
#include "xbt/quad_research.hpp"
#include <chrono>
#include <iostream>
namespace xbt {std::optional<int> diagnostic_cli(const std::vector<std::filesystem::path>&); std::optional<int> companion_cli(const std::vector<std::filesystem::path>&); }
namespace {
using namespace xbt;
void inspect(const Xbe& x){
    std::cout<<"{\"schema\":\"xbetune-native-inspect-v1\",\"sha256\":\""<<hex(x.hash())<<"\",\"size\":"<<x.bytes().size()
        <<",\"base\":"<<x.base()<<",\"size_of_image\":"<<x.image_size()<<",\"entry_point\":"<<x.entry()<<",\"build_type\":"<<json_string(x.build_type());
    if(x.certificate())std::cout<<",\"title_id\":"<<x.certificate()->title_id<<",\"title_name\":"<<json_string(x.certificate()->title)<<",\"region\":"<<x.certificate()->region;
    else std::cout<<",\"title_id\":null,\"title_name\":null,\"region\":null";
    bool first=true;auto comma=[&]{if(!first)std::cout<<',';first=false;};
    std::cout<<",\"sections\":[";
    for(auto& s:x.sections()){comma();std::cout<<"{\"name\":"<<json_string(s.name)<<",\"va\":"<<s.va<<",\"vsize\":"<<s.vsize<<",\"raw\":"<<s.raw<<",\"rawsize\":"<<s.rawsize<<",\"flags\":"<<s.flags<<'}';}
    std::cout<<"],\"kernel_imports\":[";first=true;
    for(auto i:x.imports()){comma();std::cout<<"{\"slot\":"<<i.slot<<",\"ordinal\":"<<i.ordinal<<'}';}
    auto lib=[](const Library& l){std::cout<<"{\"name\":"<<json_string(l.name)<<",\"major\":"<<l.major<<",\"minor\":"<<l.minor<<",\"build\":"<<l.build<<",\"flags\":"<<l.flags<<'}';};
    std::cout<<"],\"libs\":[";first=true;for(auto& l:x.libraries()){comma();lib(l);}
    std::cout<<"],\"kernel_library\":";if(x.kernel_library())lib(*x.kernel_library());else std::cout<<"null";
    std::cout<<",\"xapi_library\":";if(x.xapi_library())lib(*x.xapi_library());else std::cout<<"null";
    std::cout<<",\"warnings\":[";first=true;for(auto& w:x.warnings()){comma();std::cout<<json_string(w);}
    std::cout<<"],\"imports_resolved\":"<<(x.imports_resolved()?"true":"false")<<",\"patch_eligible\":false}\n";
}
int run(const std::vector<std::filesystem::path>& args){
    try{
        if(args.size()==3&&(args[1]=="companion-snapshot"||args[1]=="companion-capture")){
            auto path=args[2];
            if(std::filesystem::is_symlink(path)||!std::filesystem::is_regular_file(path)||std::filesystem::file_size(path)>4096u*96u)
                throw Error("Missing or oversized Companion report");
            auto b=load(path);
            auto capture=args[1]=="companion-snapshot"?decode_companion_snapshot(b):decode_companion_capture(b);
            std::cout<<companion_capture_json(capture)<<'\n';return 0;
        }
        if(auto status=companion_cli(args))return *status;
        if(auto status=diagnostic_cli(args))return *status;
        if(args.size()==2&&args[1]=="--version"){std::cout<<"XBETune Suite native foundation 0.1.0\n";return 0;}
        if(args.size()==4&&args[1]=="device-requests"){
            auto x=Xbe::open(args[2]);auto scan=windows_symbol_scan(x,args[3]);auto r=discover_device_requests(x,scan);
            std::cout<<device_research_json(r)<<'\n';return r.incomplete?3:0;
        }
        if(args.size()==4&&args[1]=="graphics"){
            auto x=Xbe::open(args[2]);auto scan=windows_symbol_scan(x,args[3]);auto r=discover_graphics(x,scan);
            std::cout<<graphics_research_json(r)<<'\n';return r.incomplete?3:0;
        }
        if(args.size()==4&&args[1]=="quads"){
            auto x=Xbe::open(args[2]);auto scan=windows_symbol_scan(x,args[3]);
            auto r=discover_quad_research(x,scan);
            std::cout<<quad_research_json(r)<<'\n';return r.cancelled||r.incomplete?3:0;
        }
        if(args.size()==4&&args[1]=="presentation"){
            auto x=Xbe::open(args[2]);auto scan=windows_symbol_scan(x,args[3]);auto r=discover_presentation(x,scan);
            std::cout<<presentation_json(r)<<'\n';return r.cancelled?3:0;
        }
        if(args.size()==7&&args[1]=="counter-test"&&args[6]=="--reviewed-experiment"){
            auto x=Xbe::open(args[2]);auto scan=windows_symbol_scan(x,args[5]);auto research=discover_presentation(x,scan);
            if(research.cancelled||research.leads.size()!=1||!research.blockers.empty())throw Error("No unique unblocked presentation lead");
            DiagnosticRequest req;req.original_source=x.hash();req.original_target=research.leads[0].target;req.calls=research.leads[0].calls;
            req.wrapper_component="counter-code";req.state_component="counter-state";req.reviewed=true;
            auto r=export_diagnostic(args[2],args[3],req,windows_allocator(args[4]));
            std::cout<<"{\"candidate_sha256\":\""<<hex(r.candidate)<<"\",\"state_va\":"<<r.state_va<<",\"guest_verified\":false}\n";return 0;
        }
        if(args.size()==3&&args[1]=="verify-diagnostic"){
            auto r=verify_diagnostic_export(args[2]);
            std::cout<<"{\"source_sha256\":\""<<hex(r.source)<<"\",\"candidate_sha256\":\""<<hex(r.candidate)<<"\",\"rollback_verified\":true,\"guest_verified\":false}\n";return 0;
        }
        if((args.size()==4||args.size()==5)&&args[1]=="workspace"){
            auto helper=args.size()==5?args[4]:std::filesystem::absolute(args[0]).parent_path()/"tools"/"XboxImageXploder"/"XboxImageXploder.exe";
            std::vector<Component> parts{{"reserved-code",Role::code,8192},{"reserved-data",Role::data,24576}};
            auto r=export_workspace(args[2],args[3],parts,windows_allocator(helper));
            std::cout<<"{\"schema\":\"xbetune-native-workspace-v1\",\"source_sha256\":\""<<hex(r.source)
                     <<"\",\"candidate_sha256\":\""<<hex(r.candidate)<<"\",\"code_bytes\":"<<r.code_bytes
                     <<",\"data_bytes\":"<<r.data_bytes<<",\"guest_verified\":false}\n";
            return 0;
        }
        if(args.size()==4&&args[1]=="verify-workspace"){
            auto x=Xbe::open(args[2]);auto r=decode_workspace_receipt(x,load(args[3]));
            std::cout<<"{\"source_sha256\":\""<<hex(r.source)<<"\",\"candidate_sha256\":\""<<hex(r.candidate)
                     <<"\",\"structurally_verified\":true,\"guest_verified\":false}\n";return 0;
        }
        if(args.size()!=3||(args[1]!="inspect"&&args[1]!="analyze"&&args[1]!="benchmark"&&args[1]!="research"&&args[1]!="heaps"&&args[1]!="arenas"&&args[1]!="arena-dependencies")){
            std::cerr<<"Usage: XBETune-Suite-native inspect|analyze|benchmark|research|heaps|arenas|arena-dependencies <original.xbe>\n  companion-receive / companion-verify-session (see native README)\n  companion-snapshot <report.xbh>\n  companion-capture <report.xbc>\n  workspace <original.xbe> <new-directory> [trusted-helper.exe]\n  verify-workspace <storage-only.xbe> <workspace.xbtw>\n  device-requests <original.xbe> <xbsym.exe>\n  graphics <original.xbe> <xbsym.exe>\n  quads <original.xbe> <xbsym.exe>\n  presentation <original.xbe> <xbsym.exe>\n  counter-test <original.xbe> <new-directory> <XboxImageXploder.exe> <xbsym.exe> --reviewed-experiment\n  verify-diagnostic <directory>\n  metrics-test / capture-counter / capture-metrics (explicit reviewed diagnostics; see native README)\n";return 2;
        }
        auto x=Xbe::open(args[2]);
        if(args[1]=="inspect"){inspect(x);return 0;}
        if(args[1]=="analyze"){auto a=analyze(x);std::cout<<analysis_json(a)<<'\n';return a.cancelled||a.budget_exhausted?3:0;}
        if(args[1]=="arena-dependencies"){auto a=analyze(x);auto r=discover_arena_dependencies(x,a);std::cout<<arena_dependencies_json(r)<<'\n';return r.incomplete?3:0;}
        if(args[1]=="arenas"){auto a=analyze(x);auto r=discover_arenas(x,a);std::cout<<arena_discovery_json(r)<<'\n';return r.cancelled||r.incomplete?3:0;}
        if(args[1]=="heaps"){auto a=analyze(x);auto h=discover_heaps(x,a);std::cout<<heap_discovery_json(h)<<'\n';return h.cancelled||h.truncated||a.budget_exhausted?3:0;}
        if(args[1]=="research"){AnalysisCache cache;auto a=cache.get(x);auto r=research(x,*a);std::cout<<research_json(r)<<'\n';return r.cancelled||a->budget_exhausted?3:0;}
        for(unsigned i=0;i<3;++i){
            auto start=std::chrono::steady_clock::now();auto a=analyze(x);
            auto us=std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now()-start).count();
            std::cout<<"{\"run\":"<<i+1<<",\"analysis_us\":"<<us<<",\"result\":"<<analysis_json(a)<<"}\n";
            if(a.cancelled||a.budget_exhausted)return 3;
        }
        return 0;
    }catch(const std::exception& e){std::cerr<<"XBETune Suite: "<<e.what()<<'\n';return 1;}
}
}
#ifdef _WIN32
int wmain(int argc,wchar_t** argv){
#else
int main(int argc,char** argv){
#endif
    std::vector<std::filesystem::path> args;for(int i=0;i<argc;++i)args.emplace_back(argv[i]);return run(args);
}
