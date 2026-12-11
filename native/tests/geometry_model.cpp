#include "xbt/model/geometry.hpp"
#include "xbt/model/tile.hpp"
#include <cmath>
#include <iostream>
#include <limits>
#include <numbers>
#include <string>
#include <stdexcept>
#include <array>
using namespace xbt::model;
unsigned checks=0;
void check(bool b){++checks;if(!b)throw std::runtime_error("check "+std::to_string(checks));}
void close(double a,double b){check(std::abs(a-b)<1e-8);}
template<class F> void rejects(F f){try{f();}catch(const std::invalid_argument&){++checks;return;}throw std::runtime_error("expected refusal");}
int main(){
Rect s{0,0,640,480},t{0,0,1280,720};
for(auto c:{Convention::edge,Convention::center_index})for(int i=-10;i<=10;++i)for(int j=-10;j<=10;++j){Point p{i*32.,j*24.};auto q=remap(s,t,p,c),back=remap(t,s,q,c);close(back.x,p.x);close(back.y,p.y);}
auto q=remap(s,t,{0,0},Convention::center_index);close(q.x,.5);close(q.y,.25);
auto n=project(t,{0,0});close(n.x,640);close(n.y,360);auto v=unproject(t,n);close(v.x,0);close(v.y,0);
auto r=scale_exact({320,0,320,480},{640,480},{1280,720});check(r&&r->x==640&&r->w==640&&r->h==720);check(!scale_exact({1,0,319,480},{640,480},{960,720}));
close(viewport_aspect({{720,480},4./3},{0,0,720,480}),4./3);close(viewport_aspect({{1280,720},16./9},{0,0,640,720}),8./9);
auto f=horplus(std::numbers::pi/2,Axis::horizontal,4./3,16./9);close(f.vertical,2*std::atan(.75));close(f.horizontal,2*std::atan(4./3));
rejects([&]{horplus(std::nextafter(std::numbers::pi,0.),Axis::horizontal,1./16,16.);});
rejects([&]{horplus(std::numeric_limits<double>::denorm_min(),Axis::horizontal,16.,1./16);});
auto g=map_hud({{640,480},4./3},{{1280,720},16./9},{320,240},{.5,.5});close(g.x,640);close(g.y,360);g=map_hud({{640,480},4./3},{{1280,720},16./9},{600,440},{1,1});close(g.x,1220);close(g.y,660);
auto a=map_texel({640,480},{640,480},{1280,720},Convention::edge);close(a.x,1280);close(a.y,720);close(normalized_uv({.25,.75}).x,.25);close(texel_step({1280,720}).x,1./1280);
auto quad=fit_quad({640,480},{1280,720},4,3,Convention::center_index,false);check(quad.border_clear&&quad.content.x==160&&quad.content.w==960&&quad.vertices.size()==4);close(quad.vertices[0].x,159.5);close(quad.vertices[3].u,640);check(!fit_quad({720,480},{1280,720},16,9,Convention::edge,true).border_clear);
rejects([&]{project({0,0,0,1},{0,0});});rejects([&]{horplus(1,Axis(9),1,1);});rejects([&]{normalized_uv({std::numeric_limits<double>::quiet_NaN(),0});});rejects([&]{fit_quad({640,480},{1,1},1,16,Convention::edge,false);});rejects([&]{scale_exact({639,0,2,1},{640,480},{1280,720});});
auto hd=tile_cost({1280,720,4,1,1,true,{}});check(hd.pitch==5120&&hd.rows==720&&hd.modeled_bytes==3686400&&hd.full_tags==57600);auto sd=tile_cost({640,480,2,1,1,false,{}});check(sd.pitch==1536&&sd.modeled_bytes==737280&&sd.full_tags==0);auto odd=tile_cost({641,481,2,1,1,false,{}});check(odd.pitch==1536&&odd.rows==496&&odd.modeled_bytes>=odd.nominal_bytes);
rejects([&]{tile_cost({1280,720,4,1,1,false,4096});});rejects([&]{tile_cost({4096,4096,4,3,3,false,{}});});rejects([&]{tile_cost({640,480,4,1,1,false,{}},TileProfile{0});});
Region a1{1,0,0,16384,512,0,2,0},a2{2,0,0,16384,512,2,4,0};std::array<Region,3> regions{a1,a1,a2};auto budget=region_budget(regions);check(budget.issues.empty()&&budget.peak_bytes==16384&&budget.peak_regions==1&&budget.requires_retirement_review);regions[2].first=1;budget=region_budget(regions);check(budget.issues.size()==3&&budget.peak_bytes==32768&&budget.peak_regions==2);regions[2].tag_start=76800;budget=region_budget(regions);check(budget.issues.size()==3);regions[1].pitch=1024;rejects([&]{region_budget(regions);});
std::cout<<checks<<" checks passed\n";
}
