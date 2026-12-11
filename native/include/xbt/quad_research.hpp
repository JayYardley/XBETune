#pragma once
#include "xbt/quad_experiment.hpp"

namespace xbt {
struct QuadResearch {
    Sha256 source{}, helper{};
    std::optional<std::uint32_t> shader_target, draw_target;
    model::QuadDiscovery discovery;
    std::vector<std::string> blockers;
    std::size_t unsupported_symbols{};
    bool incomplete=false, cancelled=false;
};

// Read-only automatic target selection from a completed source-bound scan.
// A recognized construction sequence does not prove its role, effective GPU
// state, storage lifetime, texture binding, or all callers and consumers.
QuadResearch discover_quad_research(const Xbe&, const SymbolScan&,
    const Limits& limits={}, std::stop_token stop={});
std::string quad_research_json(const QuadResearch&);
}
