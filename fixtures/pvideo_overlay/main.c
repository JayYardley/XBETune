/* Revision 118: staged, isolated PVIDEO experiment.
 * The CPU status strip is deliberately outside the hardware plane.
 * READ_ONLY build performs the same allocation and conversion, reads
 * register state, and never writes any NV2A registers itself.
 * ACTIVE build is explicit research only; one enable, bounded wait, stop.
 * No retail-game use. Reboot rather than retry a hardware lockup.
 */
#include <hal/video.h>
#include <xboxkrnl/xboxkrnl.h>
#include <windows.h>
#include "ini_reader.c"
#ifndef XBT_PVIDEO_READ_ONLY
#define XBT_PVIDEO_READ_ONLY 0
#endif
#define W 640u
#define H 480u
#define PITCH (W*2u)
#define DMA_BYTES (PITCH*H)
#define REG(off) (*(volatile unsigned int *)(0xfd008000u+(off)))
static unsigned short panel[128u*80u];
static xbt_native_surface screen;

static void flush(void) { __asm__ __volatile__("sfence" ::: "memory"); }
static void label(u32 x,u32 y,const char *msg,u32 color) {
    xbt_native_text(&screen,x,y,msg,color,2);
}
static void stage(u32 n,const char *msg) {
    /* Preserve the visible history of stages, even if the next MMIO
     * access blocks. A distinct row for every stage. */
    u32 y=144u+(n-1u)*20u;
    xbt_native_rect(&screen,32,y,576,16,0x102030);
    xbt_native_num(&screen,32,y,n,0xffce60,2);
    label(76,y,msg,0xffffff);flush();
    Sleep(650);
}
static void heartbeat(u32 tick) {
    xbt_native_rect(&screen,32,422,576,24,0x102030);
    label(32,426,"ALIVE:",0x6ee88a);
    xbt_native_num(&screen,128,426,tick%1000u,0xffffff,2);
    xbt_native_rect(&screen,180,426,14,14,tick&1u?0x2fe060:0x506070);
    flush();
}
static void hold(const char *msg,u32 color) {
    u32 i=0;
    xbt_native_rect(&screen,32,396,576,20,0x102030);
    label(32,398,msg,color);flush();
    while(1){heartbeat(i++);Sleep(500);}
}

int main(void) {
    xbt_native_surface s;
    xbt_native_metrics m;
    unsigned char *dma;
    u32 i,phys,bank,mask,stop,active=0,other=0;
    if(!XVideoSetMode(W,H,32,REFRESH_DEFAULT))return 1;
    screen.pixels=XVideoGetFB();if(!screen.pixels)return 1;
    screen.capacity=W*H*4u;screen.width=W;screen.height=H;
    screen.pitch=W*4u;screen.format=XBT_NATIVE_XRGB8888;screen.contract=XBT_NATIVE_LINEAR_OWNED;
    xbt_native_rect(&screen,0,0,W,H,0x102030);
    label(32,24,XBT_PVIDEO_READ_ONLY?"PVIDEO READ ONLY CONTROL":"PVIDEO ONE SHOT TEST",0xffffff);
    label(32,48,"CPU PREVIEW AT LEFT",0x60dfe8);
    label(320,48,"VIDEO TEST AT RIGHT",0xffce60);
    xbt_native_rect(&screen,320,72,128,56,0x204060);
    flush();stage(1,"DISPLAY READY");
    s.pixels=(unsigned char *)panel;s.capacity=sizeof(panel);s.width=128;s.height=80;
    s.pitch=256;s.format=XBT_NATIVE_RGB565;s.contract=XBT_NATIVE_LINEAR_OWNED;
    m.mode=1;m.fps=0xffffffffu;m.free_mib=0xffffffffu;m.total_mib=0xffffffffu;
    m.min_mib=0xffffffffu;m.frame_ms=0xffffffffu;m.pc_connected=0;
    for(i=0;i<24;i++)m.history[i]=0xffffffffu;
    if(!xbt_native_overlay(&s,&m))hold("FAILED: CPU RASTER",0xff6464);
    /* Show the actual source pattern through the CPU renderer as an
     * independent positive control, not proof of PVIDEO visibility. */
    for(i=0;i<128u*56u;i++) {
        u32 v=panel[i],rgb=(((v>>11)&31u)*255u/31u<<16)|(((v>>5)&63u)*255u/63u<<8)|((v&31u)*255u/31u);
        xbt_native_pixel(&screen,32u+i%128u,72u+i/128u,rgb);
    }
    flush();stage(2,"CPU PREVIEW READY");
    stage(3,"ALLOCATING DMA");
    /* Full 640x480 source pitch and full initialized extent, intentionally
     * larger than the output rectangle. Only this fixture pays 600 KiB. */
    dma=MmAllocateContiguousMemoryEx(DMA_BYTES,0,0x03ffffffu,4096,PAGE_READWRITE|PAGE_WRITECOMBINE);
    if(!dma)hold("FAILED: DMA ALLOCATION",0xff6464);
    stage(4,"CHECKING PHYSICAL RANGE");
    phys=(u32)MmGetPhysicalAddress(dma);
    if(!phys||phys%4096u||phys>0x04000000u-DMA_BYTES)hold("FAILED: DMA RANGE",0xff6464);
    for(i=0;i<DMA_BYTES;i+=4096u)
        if((u32)MmGetPhysicalAddress(dma+i)!=phys+i)hold("FAILED: DMA NOT CONTIGUOUS",0xff6464);
    if((u32)MmGetPhysicalAddress(dma+DMA_BYTES-1u)!=phys+DMA_BYTES-1u)hold("FAILED: DMA END",0xff6464);
    stage(5,"CONVERTING VIDEO DATA");
    /* Opaque bright magenta background and white/black source stripes.
     * Use the whole allocated extent so no uninitialized source is read. */
    for(i=0;i<DMA_BYTES;i+=4u) {
        dma[i]=107;dma[i+1]=202;dma[i+2]=107;dma[i+3]=222;
    }
    for(i=0;i<128u*56u;i++)panel[i]=((i%128u)/16u)%2u?0xffffu:0x0000u;
    if(!xbt_native_yuy2((unsigned char *)panel,sizeof(panel),256,dma,DMA_BYTES,PITCH,128,56))
        hold("FAILED: VIDEO CONVERSION",0xff6464);
    flush();stage(6,"READING VIDEO REGISTERS");
    bank=REG(0x700);mask=REG(0x140);stop=REG(0x704);
    if(bank&0x11u)hold("REFUSED: VIDEO BANK BUSY",0xff6464);
    stage(7,"VIDEO BANK IDLE");
    DbgPrint("XBT_PVIDEO_118: idle bank=%08x mask=%08x stop=%08x phys=%08x\n",bank,mask,stop,phys);
    if(XBT_PVIDEO_READ_ONLY)hold("CONTROL COMPLETE",0x6ee88a);
    /* This is not a retail resource-acquisition protocol. We own this
     * fixture's display, and mask only the known PVIDEO interrupt bits
     * to avoid relying on an interrupt consumer that was never installed.
     * No PMC/PGRAPH interrupt enables, acknowledgments or GPU resets. */
    stage(8,"MASKING VIDEO IRQ");
    if(REG(0x700)&0x11u)hold("REFUSED: VIDEO BANK BUSY",0xff6464);
    REG(0x140)=mask&~0x11u;
    if(REG(0x140)&0x11u)hold("FAILED: IRQ MASK",0xff6464);
    REG(0x100)=1u;
    stage(9,"PROGRAMMING VIDEO BANK");
    REG(0x704)=0;
    REG(0x900)=0;REG(0x908)=phys+DMA_BYTES-1u;
    REG(0x910)=0x1000;REG(0x918)=0x1000;REG(0x920)=phys;
    /* Source dimensions exceed the output window. Do not rely on a
     * small input width or on scaling; this is a cropped stripe test. */
    REG(0x928)=320u|(H<<16);REG(0x930)=0;
    REG(0x938)=1u<<20;REG(0x940)=1u<<20;
    REG(0x948)=320u|(72u<<16);REG(0x950)=128u|(56u<<16);
    REG(0x958)=PITCH|(1u<<16);
    flush();stage(10,"ENABLING ONCE");
    if(REG(0x700)&0x11u)hold("REFUSED: VIDEO BANK BUSY",0xff6464);
    REG(0x700)=1u;
    /* No polling spin, repeated enable, ISR, or live DMA rewrite. Some
     * hardware may consume this request in one frame; that is evidence,
     * not a reason to enter an unbounded rearm loop. */
    stage(11,"ENABLE RETURNED");
    for(i=0;i<12u;i++) {
        bank=REG(0x700);
        if(bank&1u)active++;
        if(bank&0x10u){other=1;break;}
        heartbeat(i);Sleep(250);
    }
    if(other)hold("OTHER BANK ACTIVE: REBOOT",0xff6464);
    stage(12,"STOPPING VIDEO BANK");
    REG(0x704)=1u;
    flush();Sleep(100);
    if(REG(0x700)&0x11u)hold("STOP NOT CONFIRMED: REBOOT",0xff6464);
    /* Keep the allocation and IRQ mask until reboot, even on failure.
     * Do not assume DMA retirement from a single idle register read. */
    DbgPrint("XBT_PVIDEO_118: stopped, active samples=%u\n",active);
    hold(active?"DONE: ACTIVE SAMPLES":"DONE: NO ACTIVE SAMPLES",0xffce60);
    return 0;
}
