#pragma once
#include "xbt/presentation.hpp"
namespace xbt {
enum class SurfaceRole { color,depth,unknown };
struct PixelFormat {
    std::uint32_t bytes{};
    SurfaceRole role=SurfaceRole::unknown;
    bool alpha=false,stencil=false,float_depth=false;
};
std::optional<PixelFormat> xbox_pixel_format(std::uint32_t);
struct SurfaceLayout {
    std::uint32_t width{},height{},format{},sample_mode=0x11;
    std::uint32_t row_alignment=1,height_alignment=1,allocation_alignment=1;
    std::optional<std::uint32_t> pitch;
};
struct SurfaceCost {std::uint64_t pitch{},rows{},bytes{};};
// Conditional linear-layout arithmetic only, not actual GPU layout.
std::optional<SurfaceCost> surface_cost(const SurfaceLayout&);
struct DisplayBudget {
    SurfaceLayout color;
    std::uint32_t backbuffers{};
    std::optional<bool> auto_depth;
    std::optional<std::uint32_t> depth_format;
};
struct DisplayCost {
    std::uint64_t color_bytes{},known_bytes{};
    std::optional<std::uint64_t> depth_bytes;
};
std::optional<DisplayCost> display_cost(const DisplayBudget&);
struct SurfaceInterval {
    std::uint32_t identity{},first{},last{};
    std::optional<std::uint64_t> bytes;
    bool operator==(const SurfaceInterval&)const=default;
};
struct SurfacePeak {std::uint64_t known_peak_bytes{};std::uint32_t unknown_peak_allocations{};};
SurfacePeak surface_peak(std::span<const SurfaceInterval>);
// Conditional tightly packed 2D mip chain only; no tile/pitch,
// metadata, palette, alignment, allocator or residency overhead.
struct TextureCost {std::uint32_t levels{};std::uint64_t bytes{};};
std::optional<TextureCost> texture_cost(std::uint32_t width,std::uint32_t height,std::uint32_t format,std::uint32_t levels);
struct SurfaceOrigin {
    std::uint32_t call_va{},target{},output_slot{},width{},height{},format{};
    std::optional<std::uint64_t> nominal_bytes;
    bool ambiguous_slot=false;
    std::vector<std::uint32_t> color_bindings,depth_bindings,copy_sources,copy_destinations,releases;
    std::size_t other_decoded_references{};
    bool texture=false;
    std::uint32_t levels{},usage{},pool{};
    std::vector<std::uint32_t> texture_bindings;
};
struct SurfaceBinding {
    std::uint32_t call_va{},color_slot{},depth_slot{};
    bool null_depth=false,depth_unknown=false;
};
struct GraphicsResearch {
    Sha256 source{};
    std::vector<SurfaceOrigin> origins;
    std::vector<SurfaceBinding> bindings;
    std::size_t unresolved_named_calls{},unsupported_symbols{};
    bool incomplete=false,cancelled=false,truncated=false;
};
// Source-bound named conventional calls and exact local PUSH arguments.
// Slot matches are conditional dependencies, not success/lifetime/provenance.
GraphicsResearch discover_graphics(const Xbe&,const SymbolScan&,const Limits& limits={},std::stop_token stop={});
std::string graphics_research_json(const GraphicsResearch&);
}
