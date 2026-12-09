#pragma once
#include "xbt/graphics.hpp"
#include "xbt/memory_policy.hpp"
namespace xbt {
struct SecondaryFormatSite {
    std::uint32_t call_va{},target{},output_slot{},width{},height{},format{};
    bool operator==(const SecondaryFormatSite&)const=default;
};
struct SecondaryFormatReview {
    MemoryScope scope;
    SymbolScan symbols;
    std::vector<SecondaryFormatSite> sites;
    // Independent evidence that each resource is private, not the
    // primary raster or shared storage; all consumers/layout reviewed.
    bool private_secondary_reviewed=false,ownership_reviewed=false,consumers_reviewed=false,
        layout_reviewed=false,color_alpha_dither_reviewed=false,depth_stencil_precision_reviewed=false;
};
struct SecondaryFormatEdit{
    SecondaryFormatSite original;
    std::uint32_t writer_va{},new_format{};
    std::uint64_t nominal_saving{};
};
struct SecondaryFormatExperiment{
    Transaction transaction;
    Sha256 plan{};
    std::vector<SecondaryFormatEdit> edits;
};
SecondaryFormatExperiment generate_secondary_format_experiment(const Xbe&,const SecondaryFormatReview&,
    const Limits& limits={},std::stop_token stop={});
SecondaryFormatExperiment export_secondary_format_experiment(const std::filesystem::path& original,
    const std::filesystem::path& fresh_directory,const SecondaryFormatReview&,const Limits& limits={},std::stop_token stop={});
SecondaryFormatExperiment verify_secondary_format_experiment(const std::filesystem::path& directory,
    const SecondaryFormatReview&,const Limits& limits={},std::stop_token stop={});
std::string secondary_format_json(const SecondaryFormatExperiment&);
}
