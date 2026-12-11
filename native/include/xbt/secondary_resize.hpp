#pragma once
#include "xbt/secondary_format.hpp"
namespace xbt {
// Exact independently reviewed surface/viewport group. One binding,
// full-surface viewport, no known copy or texture consumers.
struct SecondaryResizeReview {
    MemoryScope scope;
    SymbolScan symbols;
    SecondaryFormatSite color;
    std::optional<SecondaryFormatSite> depth;
    std::uint32_t binding_call{},viewport_call{},viewport_target{},viewport_slot{},width{},height{};
    bool private_ownership_reviewed=false,abi_reviewed=false,layout_reviewed=false,
        viewport_restore_reviewed=false,projection_reviewed=false,screen_space_reviewed=false,
        sampling_consumers_reviewed=false;
};
struct SecondaryResizeExperiment {
    Transaction transaction;
    Sha256 plan{};
    std::uint32_t width{},height{};
    std::vector<std::uint32_t> writers;
    std::vector<std::uint64_t> nominal_savings;
};
SecondaryResizeExperiment generate_secondary_resize(const Xbe&,const SecondaryResizeReview&,
    const Limits& limits={},std::stop_token stop={});
SecondaryResizeExperiment export_secondary_resize(const std::filesystem::path& original,
    const std::filesystem::path& directory,const SecondaryResizeReview&,const Limits& limits={},std::stop_token stop={});
SecondaryResizeExperiment verify_secondary_resize(const std::filesystem::path& directory,
    const SecondaryResizeReview&,const Limits& limits={},std::stop_token stop={});
std::string secondary_resize_json(const SecondaryResizeExperiment&);
}
