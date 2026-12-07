#include "xbt/cache.hpp"
#include <algorithm>
#include <array>
#include <condition_variable>
#include <map>
#include <mutex>
#include <tuple>
#include <exception>
namespace xbt {
namespace {
struct Key{
    Sha256 source;
    std::array<std::size_t,6> limits;
    std::vector<std::uint32_t> seeds;
    auto operator<=>(const Key&)const=default;
};
Key key(const Xbe& x,const Limits& l,std::span<const std::uint32_t> seeds){
    if(seeds.size()>131072)throw Error("Too many analysis seeds");
    Key k{x.hash(),{l.instructions,l.references,l.roots,l.work_items,l.issues,l.function_visits},{seeds.begin(),seeds.end()}};
    std::sort(k.seeds.begin(),k.seeds.end());k.seeds.erase(std::unique(k.seeds.begin(),k.seeds.end()),k.seeds.end());return k;
}
std::size_t weight(const Analysis& a,const Key& k){
    return sizeof(Analysis)+sizeof(Key)+k.seeds.capacity()*sizeof(std::uint32_t)
        +a.instructions.capacity()*sizeof(Instruction)+a.references.capacity()*sizeof(Reference)
        +a.functions.capacity()*sizeof(FunctionLead)+a.issues.capacity()*sizeof(Issue);
}
std::shared_ptr<const Analysis> cancelled(const Sha256& sha){
    auto a=std::make_shared<Analysis>();a->source=sha;a->cancelled=true;return a;
}
}
struct AnalysisCache::Impl{
    struct Entry{std::shared_ptr<const Analysis> value;std::size_t bytes{},last{};};
    struct Flight{std::condition_variable_any cv;bool done=false;std::shared_ptr<const Analysis> value;std::exception_ptr error;};
    mutable std::mutex mutex;
    std::map<Key,Entry> ready;
    std::map<Key,std::shared_ptr<Flight>> flights;
    CacheStats stats;
    std::size_t byte_limit,entry_limit,tick=0,generation=0;
    Impl(std::size_t bytes,std::size_t entries):byte_limit(bytes),entry_limit(entries){}
};
AnalysisCache::AnalysisCache(std::size_t bytes,std::size_t entries):impl_(std::make_unique<Impl>(bytes,entries)){
    if(bytes>1024ull*1024*1024||entries>128)throw Error("Cache budget exceeds supported limit");
}
AnalysisCache::~AnalysisCache()=default;
std::shared_ptr<const Analysis> AnalysisCache::get(const Xbe& x,const Limits& limits,std::stop_token stop,std::span<const std::uint32_t> seeds){
    if(stop.stop_requested())return cancelled(x.hash());
    // Refuse an oversized input rather than letting normalization hide a
    // caller-requested seed limit violation.
    if(seeds.size()>limits.roots)return std::make_shared<Analysis>(analyze(x,limits,stop,seeds));
    auto k=key(x,limits,seeds);auto& p=*impl_;
    for(;;){
        if(stop.stop_requested())return cancelled(x.hash());
        std::shared_ptr<Impl::Flight> flight;std::size_t generation=0;
        {
            std::unique_lock lock(p.mutex);
            if(auto i=p.ready.find(k);i!=p.ready.end()){
                ++p.stats.hits;i->second.last=++p.tick;return i->second.value;
            }
            if(auto i=p.flights.find(k);i!=p.flights.end()){
                flight=i->second;++p.stats.waits;
                if(!flight->cv.wait(lock,stop,[&]{return flight->done;}))return cancelled(x.hash());
                if(stop.stop_requested())return cancelled(x.hash());
                if(flight->error)std::rethrow_exception(flight->error);
                if(flight->value&&!flight->value->cancelled)return flight->value;
                // A cancelled leader must not poison a non-cancelled waiter.
                continue;
            }
            // Bound concurrent unique builds as well as retained results.
            if(p.flights.size()>=8)throw Error("Too many concurrent analysis requests");
            flight=std::make_shared<Impl::Flight>();p.flights.emplace(k,flight);
            ++p.stats.misses;++p.stats.builds;generation=p.generation;
        }
        std::shared_ptr<const Analysis> result;
        std::exception_ptr error;
        try{result=std::make_shared<Analysis>(analyze(x,limits,stop,k.seeds));}
        catch(...){error=std::current_exception();}
        {
            std::lock_guard lock(p.mutex);
            flight->value=result;flight->error=error;flight->done=true;
            // Cache insertion is optional; allocation failure must not strand
            // the flight or invalidate a successfully computed result.
            try{
                if(result&&!result->cancelled&&!result->budget_exhausted&&!result->ambiguous&&generation==p.generation){
                    auto bytes=weight(*result,k);
                    if(p.entry_limit&&bytes<=p.byte_limit){
                        while(!p.ready.empty()&&(p.ready.size()>=p.entry_limit||bytes>p.byte_limit-p.stats.retained_bytes)){
                            auto victim=std::min_element(p.ready.begin(),p.ready.end(),[](const auto& a,const auto& b){return a.second.last<b.second.last;});
                            p.stats.retained_bytes-=victim->second.bytes;p.ready.erase(victim);++p.stats.evictions;
                        }
                        if(p.ready.emplace(k,Impl::Entry{result,bytes,++p.tick}).second)p.stats.retained_bytes+=bytes;
                    }
                }
            }catch(const std::bad_alloc&){}
            p.flights.erase(k);p.stats.entries=p.ready.size();
        }
        flight->cv.notify_all();
        if(error)std::rethrow_exception(error);
        return result;
    }
}
CacheStats AnalysisCache::stats()const{auto& p=*impl_;std::lock_guard lock(p.mutex);return p.stats;}
void AnalysisCache::clear(){
    auto& p=*impl_;std::lock_guard lock(p.mutex);++p.generation;p.ready.clear();p.stats.entries=0;p.stats.retained_bytes=0;
}
}
