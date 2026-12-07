#include "xbt/patch.hpp"
#include "patch_internal.hpp"
#include <algorithm>
#include <map>
#include <set>
namespace xbt {
namespace {
bool eq(View a,View b){return a.size()==b.size()&&std::equal(a.begin(),a.end(),b.begin());}
struct Planned{std::size_t off;const Recipe* r;};
}
Transaction detail::apply_transaction(const Xbe& x,const Sha256& source,std::span<const Recipe> rows,bool code,std::stop_token stop){
    if(stop.stop_requested())throw Error("Patch cancelled");
    if(x.hash()!=source||!x.imports_resolved())throw Error("Source identity or thunk inventory unresolved");
    if(rows.empty()||rows.size()>max_recipes)throw Error("Invalid recipe count");
    std::map<std::string,const Recipe*> ids;std::vector<Planned> plan;std::set<std::size_t> changed;
    std::size_t total=0;
    for(auto& r:rows){
        if(stop.stop_requested())throw Error("Patch cancelled");
        if(r.id.empty()||r.id.size()>256||r.group.size()>256||!ids.emplace(r.id,&r).second)throw Error("Invalid or duplicate ID");
        if(r.expected.empty()||r.expected.size()!=r.replacement.size()||r.expected==r.replacement||!within(total,r.expected.size(),16u*1024u*1024u))throw Error("Invalid patch size");
        total+=r.expected.size();
        auto s=x.section(r.va);auto off=x.offset(r.va,r.expected.size());
        if(!s||!off||s->executable()!=code||!s->preloaded())throw Error("Patch section type or backing differs");
        auto thunk_end=std::uint64_t(x.thunk())+(x.imports().size()+1)*4;
        if(r.va<thunk_end&&x.thunk()<std::uint64_t(r.va)+r.expected.size())throw Error("Kernel thunk overlap");
        if(!eq(slice(x.bytes(),*off,r.expected.size()),r.expected))throw Error("Expected bytes differ");
        plan.push_back({*off,&r});changed.insert(s->header);
    }
    using Unit=std::pair<bool,std::string>;
    auto unit=[](const Recipe& r)->Unit{return r.group.empty()?Unit{false,r.id}:Unit{true,r.group};};
    std::map<Unit,std::set<Unit>> graph,reverse;std::size_t edges=0;
    for(auto& r:rows){
        auto u=unit(r);auto& deps=graph[u];
        for(auto& d:r.dependencies){
            if(++edges>262144||d.size()>256)throw Error("Dependency budget exceeded");
            auto i=ids.find(d);if(i==ids.end())throw Error("Missing dependency");
            auto v=unit(*i->second);if(v!=u||r.group.empty())deps.insert(v);
        }
        for(auto& c:r.conflicts){if(++edges>262144||c.size()>256)throw Error("Relationship budget exceeded");if(ids.contains(c))throw Error("Conflict");}
    }
    std::vector<Unit> ready;
    for(auto& [u,deps]:graph){if(deps.empty())ready.push_back(u);for(auto& d:deps)reverse[d].insert(u);}
    std::size_t seen=0;
    while(!ready.empty()){auto u=ready.back();ready.pop_back();++seen;for(auto& c:reverse[u]){auto& d=graph[c];d.erase(u);if(d.empty())ready.push_back(c);}}
    if(seen!=graph.size())throw Error("Cyclic dependencies");
    std::sort(plan.begin(),plan.end(),[](auto a,auto b){return a.off<b.off;});
    for(std::size_t i=1;i<plan.size();++i)if(plan[i].off<plan[i-1].off+plan[i-1].r->expected.size())throw Error("Overlapping patch spans");
    Transaction tx;tx.source=source;tx.image.assign(x.bytes().begin(),x.bytes().end());
    for(auto& p:plan){auto& r=*p.r;std::copy(r.replacement.begin(),r.replacement.end(),tx.image.begin()+static_cast<std::ptrdiff_t>(p.off));tx.journal.push_back({p.off,r.expected,r.replacement});}
    for(auto& s:x.sections()){
        if(!changed.contains(s.header))continue;
        auto digest=section_digest(slice(tx.image,s.raw,s.rawsize));auto off=s.header+36;auto before=slice(x.bytes(),off,20);
        if(eq(before,digest))continue;
        tx.journal.push_back({off,Bytes(before.begin(),before.end()),Bytes(digest.begin(),digest.end())});
        std::copy(digest.begin(),digest.end(),tx.image.begin()+static_cast<std::ptrdiff_t>(off));
    }
    tx.candidate=sha256(tx.image);
    if(stop.stop_requested())throw Error("Patch cancelled");
    return tx;
}
Transaction apply(const Xbe& x,const Sha256& source,std::span<const Recipe> rows){
    return detail::apply_transaction(x,source,rows,false,{});
}
Bytes restore(View candidate,const Transaction& tx){
    if(candidate.size()>max_file||sha256(candidate)!=tx.candidate||tx.journal.empty()||tx.journal.size()>max_recipes+1024)throw Error("Invalid candidate or journal");
    std::vector<std::pair<std::size_t,std::size_t>> spans;
    for(auto& c:tx.journal){
        if(c.before.empty()||c.before.size()!=c.after.size()||!within(c.offset,c.after.size(),candidate.size())||!eq(slice(candidate,c.offset,c.after.size()),c.after))throw Error("Journal bytes differ");
        spans.emplace_back(c.offset,c.offset+c.after.size());
    }
    std::sort(spans.begin(),spans.end());for(std::size_t i=1;i<spans.size();++i)if(spans[i].first<spans[i-1].second)throw Error("Journal overlap");
    Bytes out(candidate.begin(),candidate.end());for(auto& c:tx.journal)std::copy(c.before.begin(),c.before.end(),out.begin()+static_cast<std::ptrdiff_t>(c.offset));
    if(sha256(out)!=tx.source)throw Error("Restored source hash differs");return out;
}
}
