#pragma once
#include "xbt/model/geometry.hpp"
#include <array>
#include <span>
#include <string>
namespace xbt::model {
struct DecodedSite {std::uint32_t va{};std::vector<std::uint8_t> bytes;};
enum class QuadStorage : std::uint8_t {absolute, stack, frame};
struct QuadStore {std::uint32_t va{},destination{},bits{};std::uint8_t immediate_offset=6;bool operator==(const QuadStore&)const=default;};
struct QuadLead {
    std::uint32_t shader_call{},draw_call{},buffer{};
    std::array<QuadStore,24> stores{}; // address order, not instruction order
    std::vector<std::uint32_t> sequence;
    QuadStorage storage=QuadStorage::absolute;
    std::int32_t frame_base{}; // signed EBP displacement, not VA
    std::uint32_t frame_bytes{};
    bool operator==(const QuadLead&)const=default;
};
struct QuadDiscovery {std::vector<QuadLead> leads;std::size_t unresolved_draws{};};
// Caller supplies trusted decoded instruction boundaries and exact conventional
// symbol targets. A lead is a local shape, not proof of effective state.
QuadDiscovery discover_quads(std::span<const DecodedSite>,std::uint32_t shader_target,std::uint32_t draw_target);
enum class UvKind {normalized,linear};
struct QuadReview {Rect source,target;Extent source_texture,target_texture;Convention position=Convention::edge;UvKind uv=UvKind::normalized;};
struct QuadEdit {QuadStore original;std::uint32_t replacement{};};
// Only axis-aligned TL/TR/BL/BR strip, constant depth/rhw, bounded UVs.
// Rounded float output must retain strictly positive rectangle dimensions.
// Texture convention is explicitly edge; no inferred sampling state.
std::vector<QuadEdit> plan_quad(const QuadLead&,const QuadReview&);
}
