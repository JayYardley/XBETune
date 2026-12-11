#pragma once
#include <cstdint>
#include <optional>
#include <vector>
namespace xbt::model {
struct Extent { std::uint32_t w,h; };
struct Point { double x,y; };
struct Rect { std::uint32_t x,y,w,h; };
enum class Axis { horizontal,vertical };
enum class Convention { edge,center_index };
struct Fov { double horizontal,vertical; };
struct Raster { Extent pixels; double display_aspect; };
// Explicit conventions: no inference from dimensions or constant values.
Point project(Rect viewport,Point ndc);
Point unproject(Rect viewport,Point pixel);
Point remap(Rect source,Rect target,Point pixel,Convention);
std::optional<Rect> scale_exact(Rect region,Extent source,Extent target);
Point map_hud(Raster source,Raster target,Point pixel,Point anchor);
double viewport_aspect(Raster raster,Rect viewport);
Fov horplus(double radians,Axis axis,double old_aspect,double new_aspect);
Point map_texel(Point coordinate,Extent old_texture,Extent new_texture,Convention);
Point normalized_uv(Point uv);
Point texel_step(Extent texture);
struct Vertex { float x,y,z,rhw,u,v; };
struct Quad { std::vector<Vertex> vertices; Rect content; bool border_clear; };
// Conditional geometry only. No draw calls or executable edits.
Quad fit_quad(Extent texture,Extent output,std::uint32_t aspect_w,std::uint32_t aspect_h,Convention,bool normalized);
}
