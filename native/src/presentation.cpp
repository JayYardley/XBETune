#include "xbt/presentation.hpp"
#include <algorithm>
#include <charconv>
#include <map>
#include <set>
#include <sstream>
namespace xbt {
namespace {
void require(bool b,const char* why){if(!b)throw Error(why);}
std::string_view take(std::string_view& s,std::string_view delim){
    auto i=s.find(delim);require(i!=std::string_view::npos,"Malformed symbol row");
    auto v=s.substr(0,i);s.remove_prefix(i+delim.size());return v;
}
void prefix(std::string_view& s,std::string_view p){require(s.starts_with(p),"Unexpected symbol protocol");s.remove_prefix(p.size());}
std::uint32_t number(std::string_view s){
    std::uint32_t n{};auto [end,e]=std::from_chars(s.data(),s.data()+s.size(),n);
    require(e==std::errc{}&&end==s.data()+s.size(),"Invalid symbol number");return n;
}
bool printable(std::string_view s,std::size_t max){
    return !s.empty()&&s.size()<=max&&std::all_of(s.begin(),s.end(),[](unsigned char c){return c>=32&&c<=126&&c!='"'&&c!='\\';});
}
std::string family(const SymbolMatch& s){
    // Conventional named targets only. LTCG or register-specialized variants
    // need their own evidence adapter rather than stripping ABI metadata.
    if(s.library!="D3D8"&&s.library!="D3DX8")return {};
    auto n=std::string_view(s.name);
    if(auto i=n.rfind('_');i!=std::string_view::npos&&n.size()-i==5&&
       std::all_of(n.begin()+static_cast<std::ptrdiff_t>(i+1),n.end(),[](char c){return c>='0'&&c<='9';}))n=n.substr(0,i);
    if(n=="D3DDevice_Present"||n=="D3DDevice_Swap"||n=="IDirect3DDevice8_Present"||n=="IDirect3DDevice8_Swap")return std::string(n);
    return {};
}
bool executable(const Xbe& x,std::uint32_t va,std::size_t n){
    auto s=x.section(va);return s&&s->preloaded()&&s->executable()&&x.offset(va,n);
}
}
SymbolScan parse_symbol_scan(const Sha256& source,const Sha256& helper,std::string_view text){
    require(text.size()<=8u*1024u*1024u,"Symbol output exceeds budget");
    SymbolScan out{source,helper,{}};
    auto line=[&]{
        auto v=take(text,"\n");if(v.ends_with('\r'))v.remove_suffix(1);
        require(v.size()<=1024,"Symbol line exceeds budget");return v;
    };
    require(line()==std::string("XBT-SYMBOLS ")+std::string(symbol_revision),"Symbol helper revision differs");
    bool complete=false;
    while(!text.empty()){
        auto s=line();
        if(s=="XBT-SYMBOLS-COMPLETE"){complete=true;break;}
        require(out.symbols.size()<65536,"Symbol count exceeds budget");
        prefix(s,"{\"lib\":\"");auto lib=take(s,"\",\"name\":\"");auto name=take(s,"\",\"va\":");
        auto va=number(take(s,",\"build\":"));auto build=number(take(s,"}"));
        require(s.empty()&&printable(lib,32)&&printable(name,512)&&va&&build<=65535,"Invalid symbol row");
        out.symbols.push_back({va,build,std::string(lib),std::string(name)});
    }
    require(complete&&text.empty(),"Incomplete symbol scan");return out;
}
PresentationResearch discover_presentation(const Xbe& x,const SymbolScan& scan,const Limits& limits,std::stop_token stop){
    require(x.hash()==scan.source&&scan.symbols.size()<=65536,"Symbol scan source or count differs");
    PresentationResearch out;out.source=x.hash();
    auto a=analyze(x,limits,stop);
    if(a.cancelled){out.cancelled=true;return out;}
    if(a.ambiguous||a.budget_exhausted){out.blockers.push_back("Incomplete or ambiguous instruction analysis");return out;}
    std::map<std::uint32_t,std::set<std::string>> names;
    std::set<std::uint32_t> conflicted;
    for(auto& s:scan.symbols){
        if(stop.stop_requested()){out.cancelled=true;out.leads.clear();return out;}
        auto n=family(s);
        if(!n.empty())names[s.va].insert(n);
        else if(s.name.find("Present")!=std::string::npos||s.name.find("Swap")!=std::string::npos)conflicted.insert(s.va);
    }
    if(names.size()>64){out.blockers.push_back("Too many presentation symbol targets");return out;}
    for(auto& [va,labels]:names){
        if(labels.size()!=1||conflicted.contains(va)||!executable(x,va,1)||!a.instruction(va)){
            out.blockers.push_back("Ambiguous or unreachable named presentation target");continue;
        }
        PresentationLead lead{va,*labels.begin(),{}};bool unsafe=false;
        for(auto ref:a.incoming(va)){
            if(ref.kind!=RefKind::call){unsafe=true;break;}
            auto i=a.instruction(ref.from);auto bytes=x.read(ref.from,5);
            if(!i||i->flow!=Flow::call||i->size!=5||i->target!=va||!bytes||(*bytes)[0]!=0xe8||
               !executable(x,ref.from,5)||!a.covers(ref.from,5)||ref.from==x.entry()){unsafe=true;break;}
            for(std::uint32_t k=0;k<5;++k)if(!a.incoming(ref.from+k).empty())unsafe=true;
            if(unsafe)break;
            lead.calls.push_back(ref.from);
            if(lead.calls.size()>16){unsafe=true;break;}
        }
        if(unsafe||lead.calls.empty()){out.blockers.push_back("Presentation callers have unresolved ownership");continue;}
        std::sort(lead.calls.begin(),lead.calls.end());
        out.leads.push_back(std::move(lead));
    }
    if(out.leads.empty())out.blockers.push_back("No conventional named reachable presentation call group");
    if(out.leads.size()>1)out.blockers.push_back("Multiple presentation targets require independent qualification");
    if(!a.issues.empty())out.blockers.push_back("Unresolved original control flow may block diagnostic installation");
    return out;
}
std::string presentation_json(const PresentationResearch& r){
    std::ostringstream o;o<<"{\"schema\":\"xbetune-native-presentation-v1\",\"source_sha256\":\""<<hex(r.source)
      <<"\",\"cancelled\":"<<(r.cancelled?"true":"false")<<",\"leads\":[";
    bool first=true;
    for(auto& l:r.leads){
        if(!first)o<<',';first=false;o<<"{\"target\":"<<l.target<<",\"name\":"<<json_string(l.name)<<",\"calls\":[";
        bool comma=false;for(auto c:l.calls){if(comma)o<<',';comma=true;o<<c;}o<<"]}";
    }
    o<<"],\"blockers\":[";first=true;for(auto& b:r.blockers){if(!first)o<<',';first=false;o<<json_string(b);}
    o<<"],\"automatic_patch_eligible\":false,\"presentation_verified\":false}";return o.str();
}
}
