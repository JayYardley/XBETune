#pragma once
#include "xbt/probe_report.hpp"
namespace xbt {
enum class DisplayReduction : std::uint32_t { one_fewer_buffer=1,no_multisampling=2,color16=3,depth16=4 };
// Exact call inventory, independently reviewed original 13-field values.
// Review flags do not prove all hidden/inlined device consumers are known.
struct DisplaySiteReview {
    std::uint32_t call_va{},target{};
    std::array<std::uint32_t,13> fields{};
};
struct DisplayReductionReview {
    MemoryScope scope;
    SymbolScan symbols;
    DisplayReduction reduction{};
    std::vector<DisplaySiteReview> sites;
    bool lifecycle_reviewed=false,consumers_reviewed=false,layout_reviewed=false;
    bool buffer_indices_timing_reviewed=false,resolve_reviewed=false;
    bool color_alpha_dither_reviewed=false,depth_stencil_precision_reviewed=false;
};
struct DisplaySiteEdit {
    std::uint32_t call_va{},target{},writer_va{},field_offset{},before{},after{};
    std::uint64_t nominal_before{},nominal_after{};
    std::array<std::uint32_t,13> expected_fields{};
};
struct DisplayExperiment {
    Transaction transaction;
    Sha256 plan{};
    DisplayReduction reduction{};
    std::vector<DisplaySiteEdit> sites;
    // Minimum individual request saving; never sum mutually exclusive
    // CreateDevice/Reset requests or claim physical reclamation.
    std::uint64_t minimum_nominal_saving{};
};
DisplayExperiment generate_display_experiment(const Xbe&,const DisplayReductionReview&,
    const Limits& limits={},std::stop_token stop={});
DisplayExperiment export_display_experiment(const std::filesystem::path& original,
    const std::filesystem::path& new_directory,const DisplayReductionReview&,
    const Limits& limits={},std::stop_token stop={});
DisplayExperiment verify_display_experiment(const std::filesystem::path& directory,
    const DisplayReductionReview&,const Limits& limits={},std::stop_token stop={});
std::string display_experiment_json(const DisplayExperiment&);
// Compare published device parameters against one independently chosen
// static variant. Reports may contain other probe kinds. Missing rows
// are missing evidence, not success. Not scanout/geometry/identity proof.
struct DisplayObservation {
    std::size_t matched{},missing{},different{},failed{};
    bool all_requests_observed=false;
};
DisplayObservation compare_display_observations(const DisplayExperiment&,const ProbeReport&,bool trial);
}
