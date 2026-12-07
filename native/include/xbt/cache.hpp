#pragma once
#include "xbt/analysis.hpp"
#include <memory>
namespace xbt {
struct CacheStats {
    std::size_t hits{},misses{},waits{},builds{},evictions{},entries{},retained_bytes{};
};
// Local, bounded, shared immutable analyses. Key includes the full
// original SHA, all resource limits and canonical explicit seeds.
// Incomplete or cancelled builds are never retained. No disk trust.
class AnalysisCache {
public:
    explicit AnalysisCache(std::size_t byte_limit=128u*1024u*1024u,std::size_t entry_limit=8);
    ~AnalysisCache();
    AnalysisCache(const AnalysisCache&)=delete;
    AnalysisCache& operator=(const AnalysisCache&)=delete;
    std::shared_ptr<const Analysis> get(const Xbe&,const Limits& limits={},std::stop_token stop={},
                                       std::span<const std::uint32_t> seeds={});
    CacheStats stats()const;
    void clear();
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
}
