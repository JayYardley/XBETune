#pragma once
#include <cstdint>
#include <optional>
#include <span>
#include <vector>
#include <string>
namespace xbt::model {
// Conditional profile, not a hardware capability query. No compression
// savings subtracted from allocation bytes, and no tile programming.
struct TileProfile { std::uint32_t height_alignment=16,tag_bytes=64,tag_granularity=256,tag_capacity=76800; };
struct TileLayout { std::uint32_t width,height,bytes_per_pixel,sample_x=1,sample_y=1; bool depth=false; std::optional<std::uint32_t> pitch; };
struct TileCost {std::uint32_t pitch,rows;std::uint64_t nominal_bytes,modeled_bytes,full_tags;};
TileCost tile_cost(TileLayout,TileProfile={});
struct Region {std::uint32_t identity,slot;std::uint64_t base,size;std::uint32_t pitch,first,last;std::optional<std::uint32_t> tag_start;bool operator==(const Region&)const=default;};
struct RegionBudget {std::uint64_t peak_bytes{},peak_tags{};std::uint32_t peak_regions{};std::vector<std::string> issues;bool requires_retirement_review=false;};
RegionBudget region_budget(std::span<const Region>,std::uint32_t ram_mib=64,TileProfile={});
}
