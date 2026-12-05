/* Independent hardware overlay experiment. This executable owns display
 * and PVIDEO. Not safe to transplant register setup into retail games.
 * Register layout checked against xemu NV2A and nxdk_pgraph_tests.
 */
#include <hal/video.h>
#include <xboxkrnl/xboxkrnl.h>
#include <windows.h>
#include "ini_reader.c"
#define PANEL_W 128u
#define PANEL_H 80u
#define PITCH 1280u
#define DMA_BYTES (PITCH*PANEL_H)
#define REG(off) (*(volatile unsigned int *)(0xfd008000u+(off)))
static unsigned short panel[PANEL_W*PANEL_H];
int main(void) {
    xbt_native_surface s;
    xbt_native_metrics m;
    unsigned char *fb,*dma;
    u32 i,phys;
    if(!XVideoSetMode(640,480,32,REFRESH_DEFAULT))return 1;
    fb=XVideoGetFB();if(!fb)return 1;
    for(i=0;i<640u*480u*4u;i+=4u){fb[i]=64;fb[i+1]=32;fb[i+2]=16;fb[i+3]=255;}
    s.pixels=(unsigned char *)panel;s.capacity=sizeof(panel);s.width=PANEL_W;s.height=PANEL_H;
    s.pitch=PANEL_W*2u;s.format=XBT_NATIVE_RGB565;s.contract=XBT_NATIVE_LINEAR_OWNED;
    m.mode=3;m.fps=0xffffffffu;m.free_mib=0xffffffffu;m.total_mib=0xffffffffu;m.min_mib=0xffffffffu;m.frame_ms=0xffffffffu;m.pc_connected=0;
    for(i=0;i<24;i++)m.history[i]=0xffffffffu;
    {
        MM_STATISTICS stats;stats.Length=sizeof(stats);
        if(MmQueryStatistics(&stats)==0&&stats.AvailablePages<=stats.TotalPhysicalPages) {
            m.total_mib=stats.TotalPhysicalPages/256u;m.free_mib=stats.AvailablePages/256u;m.min_mib=m.free_mib;
        }
    }
    if(!xbt_native_overlay(&s,&m))return 1;
    /* Dedicated contiguous, GPU-addressable fixture buffer. The full
     * scanline pitch is intentional for the first hardware experiment. */
    dma=MmAllocateContiguousMemoryEx(DMA_BYTES,0,0x03ffffffu,4096,PAGE_READWRITE|PAGE_WRITECOMBINE);
    if(!dma)return 1;
    phys=(u32)MmGetPhysicalAddress(dma);
    if(!phys||phys>0x04000000u-DMA_BYTES||MmGetPhysicalAddress(dma+DMA_BYTES-1u)!=phys+DMA_BYTES-1u)return 1;
    for(i=0;i<DMA_BYTES;i++)dma[i]=(i&1)?128:16;
    if(!xbt_native_yuy2((unsigned char *)panel,sizeof(panel),PANEL_W*2u,dma,DMA_BYTES,PITCH,PANEL_W,PANEL_H))return 1;
    __asm__ __volatile__("sfence" ::: "memory");
    /* Never use the other bank. Only this owned fixture may configure
     * PVIDEO. Refuse a pre-existing enabled bank before touching it. */
    if(REG(0x700)&0x11u){DbgPrint("XBT_PVIDEO: busy, refused\n");return 1;}
    REG(0x704)=0;
    REG(0x900)=0;REG(0x908)=phys+DMA_BYTES-1u;
    REG(0x910)=0x1000;REG(0x918)=0x1000;REG(0x920)=phys;
    REG(0x928)=PANEL_W|(PANEL_H<<16);REG(0x930)=0;
    REG(0x938)=1u<<20;REG(0x940)=1u<<20;
    REG(0x948)=32u|(24u<<16);REG(0x950)=PANEL_W|(PANEL_H<<16);
    REG(0x958)=PITCH|(1u<<16);
    DbgPrint("XBT_PVIDEO: requested independent bank zero panel\n");
    /* Immutable DMA buffer for entire run; no writes while scanout uses it.
     * The fixture never frees memory until reboot and never clears bank 1. */
    while(1) {if(REG(0x700)&0x10u){DbgPrint("XBT_PVIDEO: other bank active; no rearm\n");while(1)Sleep(1000);}if(!(REG(0x700)&1u))REG(0x700)=1u;Sleep(16);}
    return 0;
}
