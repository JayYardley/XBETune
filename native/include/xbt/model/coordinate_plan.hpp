#pragma once
#include "xbt/model/geometry.hpp"
#include <array>
#include <span>
namespace xbt::model {
using InstructionBytes = std::array<std::uint8_t,5>;
// Ordered operands: X then Y, or single FOV angle in radians.
// Roles are explicit independent review evidence, never inferred from bytes.
enum class CoordinateKind : std::uint8_t {
    viewport_point, hud_point, linear_texel, reciprocal_texel,
    normalized_uv, horizontal_fov, vertical_fov
};
struct CoordinateSite { std::uint32_t va{}; InstructionBytes expected{}; };
struct CoordinateGroup {
    CoordinateKind kind{};
    Raster source{}, target{};
    Rect source_viewport{},target_viewport{};
    Extent source_texture{},target_texture{};
    Point anchor{};
    Convention convention=Convention::edge;
    std::vector<CoordinateSite> sites;
};
struct CoordinateEdit {
    std::uint32_t va{}; InstructionBytes before{},after{};
    std::uint32_t group{};
    bool changed() const noexcept {return before!=after;}
};
struct CoordinatePlan {std::vector<CoordinateEdit> sites; std::size_t changes{};};
// Validate complete typed groups; include unchanged members in the returned
// inventory for exact readback. No executable access or patch authorization.
CoordinatePlan plan_coordinates(std::span<const CoordinateGroup> groups);
float decode_float(InstructionBytes);
InstructionBytes float_instruction(std::uint8_t opcode,float value);
}
