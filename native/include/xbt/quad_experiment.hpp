#pragma once
#include "xbt/memory_policy.hpp"
#include "xbt/presentation.hpp"
#include "xbt/model/quad_discovery.hpp"
namespace xbt {
struct QuadExperimentReview {
    MemoryScope scope;
    SymbolScan symbols;
    std::uint32_t shader_target{},draw_target{},draw_call{};
    model::QuadLead original;
    model::QuadReview geometry;
    bool abi_reviewed=false,private_storage_reviewed=false,consumer_closure_reviewed=false,
        effective_state_reviewed=false,viewport_texture_reviewed=false,conventions_reviewed=false,stack_lifetime_reviewed=false;
};
struct QuadExperiment {Transaction transaction;Sha256 plan{};std::vector<model::QuadEdit> stores;};
model::QuadDiscovery discover_xbe_quads(const Xbe&,const SymbolScan&,std::uint32_t shader_target,
    std::uint32_t draw_target,const Limits& limits={},std::stop_token stop={});
QuadExperiment generate_quad_experiment(const Xbe&,const QuadExperimentReview&,View base_ini,View hardware,
    const Limits& limits={},std::stop_token stop={});
}
