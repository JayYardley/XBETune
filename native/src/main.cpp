#include "xbt/core.hpp"
#include "xbt/analysis.hpp"
#include "xbt/cache.hpp"
#include "xbt/research.hpp"
#include <chrono>
#include <iostream>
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
        if(args.size()==2&&args[1]=="--version"){std::cout<<"XBETune Suite native foundation 0.1.0\n";return 0;}
        if(args.size()!=3||(args[1]!="inspect"&&args[1]!="analyze"&&args[1]!="benchmark"&&args[1]!="research")){
            std::cerr<<"Usage: XBETune-Suite-native inspect|analyze|benchmark|research <original.xbe>\n";return 2;
        }
        auto x=Xbe::open(args[2]);
        if(args[1]=="inspect"){inspect(x);return 0;}
        if(args[1]=="analyze"){auto a=analyze(x);std::cout<<analysis_json(a)<<'\n';return a.cancelled||a.budget_exhausted?3:0;}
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
