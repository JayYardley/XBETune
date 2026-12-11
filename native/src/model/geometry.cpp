#include "xbt/model/geometry.hpp"
#include <cmath>
#include <numbers>
#include <stdexcept>
namespace xbt::model {
namespace {
void require(bool ok){if(!ok)throw std::invalid_argument("invalid or unresolved geometry");}
void valid(Extent e){require(e.w&&e.h&&e.w<=8192&&e.h<=8192);}
void valid(Rect r){valid(Extent{r.w,r.h});require(std::uint64_t(r.x)+r.w<=8192&&std::uint64_t(r.y)+r.h<=8192);}
void valid(Point p){require(std::isfinite(p.x)&&std::isfinite(p.y)&&std::abs(p.x)<=1e9&&std::abs(p.y)<=1e9);}
void aspect(double a){require(std::isfinite(a)&&a>=1./16&&a<=16.);}
void valid(Raster r){valid(r.pixels);aspect(r.display_aspect);}
void within(Rect r,Extent e){valid(r);valid(e);require(std::uint64_t(r.x)+r.w<=e.w&&std::uint64_t(r.y)+r.h<=e.h);}
double offset(Convention c){switch(c){case Convention::edge:return 0.;case Convention::center_index:return .5;}throw std::invalid_argument("unknown coordinate convention");}
}
Point project(Rect r,Point p){valid(r);valid(p);return {r.x+(p.x+1)*r.w/2.,r.y+(1-p.y)*r.h/2.};}
Point unproject(Rect r,Point p){valid(r);valid(p);return {2*(p.x-r.x)/r.w-1,1-2*(p.y-r.y)/r.h};}
Point remap(Rect s,Rect t,Point p,Convention c){valid(p);const double d=offset(c);auto q=project(t,unproject(s,{p.x+d,p.y+d}));return {q.x-d,q.y-d};}
std::optional<Rect> scale_exact(Rect r,Extent s,Extent t){within(r,s);valid(t);auto x=std::uint64_t(r.x)*t.w,y=std::uint64_t(r.y)*t.h,w=std::uint64_t(r.w)*t.w,h=std::uint64_t(r.h)*t.h;if(x%s.w||w%s.w||y%s.h||h%s.h)return {};return Rect{std::uint32_t(x/s.w),std::uint32_t(y/s.h),std::uint32_t(w/s.w),std::uint32_t(h/s.h)};}
Point map_hud(Raster s,Raster t,Point p,Point a){valid(s);valid(t);valid(p);valid(a);require(a.x>=0&&a.x<=1&&a.y>=0&&a.y<=1);double sy=double(t.pixels.h)/s.pixels.h,sx=sy*(s.display_aspect*s.pixels.h/s.pixels.w)/(t.display_aspect*t.pixels.h/t.pixels.w);return {a.x*t.pixels.w+(p.x-a.x*s.pixels.w)*sx,a.y*t.pixels.h+(p.y-a.y*s.pixels.h)*sy};}
double viewport_aspect(Raster r,Rect v){valid(r);within(v,r.pixels);return double(v.w)/v.h*r.display_aspect*r.pixels.h/r.pixels.w;}
Fov horplus(double a,Axis axis,double old_a,double new_a){
    aspect(old_a);aspect(new_a);
    require(std::isfinite(a)&&a>0&&a<std::numbers::pi);
    double v;
    switch(axis){
    case Axis::vertical:v=a;break;
    case Axis::horizontal:v=2*std::atan(std::tan(a/2)/old_a);break;
    default:throw std::invalid_argument("unknown FOV axis");
    }
    const double h=2*std::atan(std::tan(v/2)*new_a);
    // Even finite valid inputs can round a nearly flat projection to pi,
    // or underflow a very narrow angle to zero. Neither is a valid FOV.
    require(std::isfinite(h)&&std::isfinite(v)&&h>0&&v>0&&
        h<std::numbers::pi&&v<std::numbers::pi);
    return {h,v};
}
Point map_texel(Point p,Extent s,Extent t,Convention c){valid(s);valid(t);valid(p);double d=offset(c);return {(p.x+d)*t.w/s.w-d,(p.y+d)*t.h/s.h-d};}
Point normalized_uv(Point p){valid(p);return p;}
Point texel_step(Extent e){valid(e);return {1./e.w,1./e.h};}
Quad fit_quad(Extent texture,Extent output,std::uint32_t aw,std::uint32_t ah,Convention c,bool norm){valid(texture);valid(output);require(aw&&ah&&aw<=8192&&ah<=8192);aspect(double(aw)/ah);std::uint32_t w=output.w,h=output.h;if(std::uint64_t(w)*ah>=std::uint64_t(h)*aw)w=std::uint32_t(std::uint64_t(h)*aw/ah);else h=std::uint32_t(std::uint64_t(w)*ah/aw);require(w&&h);Rect r{(output.w-w)/2,(output.h-h)/2,w,h};float d=static_cast<float>(offset(c)),l=float(r.x)-d,t=float(r.y)-d,b=float(r.y+r.h)-d,rr=float(r.x+r.w)-d,u=norm?1.f:float(texture.w),v=norm?1.f:float(texture.h);return {{{l,t,0,1,0,0},{rr,t,0,1,u,0},{l,b,0,1,0,v},{rr,b,0,1,u,v}},r,w!=output.w||h!=output.h};}
}
