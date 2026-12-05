/* Original native-overlay visible test, not a retail-game patch.
 * Own the video mode and CPU framebuffer. Never initialize pbkit over a game.
 */
#include <hal/video.h>
#include <xboxkrnl/xboxkrnl.h>
#include <windows.h>
#include "ini_reader.c"
static unsigned char scratch[4096];
int main(void) {
    xbt_native_surface s;
    xbt_native_metrics m;
    u32 i,pixels=0,pass;
    if(!XVideoSetMode(640,480,32,REFRESH_DEFAULT))return 1;
    s.pixels=XVideoGetFB();
    s.capacity=640u*480u*4u;s.width=640;s.height=480;s.pitch=640u*4u;
    s.format=XBT_NATIVE_XRGB8888;s.contract=XBT_NATIVE_LINEAR_OWNED;
    if(!s.pixels)return 1;
    /* Single owned display buffer. No GPU draws or competing renderer. */
    for(i=0;i<s.capacity;i+=4) {
        s.pixels[i]=36;s.pixels[i+1]=26;s.pixels[i+2]=20;s.pixels[i+3]=255;
    }
    pass=xbt_native_overlay_selftest(scratch,sizeof(scratch),&pixels);
    m.mode=3;m.fps=60;m.free_mib=24;m.total_mib=64;m.min_mib=21;m.frame_ms=16;m.pc_connected=0;
    for(i=0;i<24;i++)m.history[i]=8+i%9;
    if(!pass||!xbt_native_overlay(&s,&m))return 1;
    DbgPrint("XBT_NATIVE_OVERLAY: PASS; private pixels=%u; visible marker requested\n",pixels);
    /* Live memory statistics; there is no game presentation rate in this
     * owned static display, so FPS and frame time remain unavailable. */
    m.fps=0xffffffffu;m.frame_ms=0xffffffffu;m.min_mib=0xffffffffu;
    for(i=0;i<24;i++)m.history[i]=0xffffffffu;
    while(1) {
        MM_STATISTICS stats;
        stats.Length=sizeof(stats);
        if(MmQueryStatistics(&stats)==0 && stats.TotalPhysicalPages && stats.AvailablePages<=stats.TotalPhysicalPages) {
            m.total_mib=stats.TotalPhysicalPages/256u;m.free_mib=stats.AvailablePages/256u;
            if(m.free_mib<m.min_mib)m.min_mib=m.free_mib;
        } else {m.total_mib=0xffffffffu;m.free_mib=0xffffffffu;}
        for(i=0;i<s.capacity;i+=4) {s.pixels[i]=36;s.pixels[i+1]=26;s.pixels[i+2]=20;s.pixels[i+3]=255;}
        xbt_native_overlay(&s,&m);
        __asm__ __volatile__("sfence" ::: "memory");
        Sleep(1000);
    }
    return 0;
}
