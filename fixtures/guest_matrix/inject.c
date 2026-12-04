/* Original, deliberately reserved hook/cave/storage for injector proof. */
#include <xboxkrnl/xboxkrnl.h>
#include <hal/debug.h>
#include <hal/video.h>
#include <windows.h>
#include <stdint.h>
#include "fixture.h"

/* Keep all five imports in the original executable via actual reads/calls.
 * Volatile accesses prevent optimization from removing the references.
 */
static volatile uintptr_t keep[5];
struct reservation { unsigned marker[4]; volatile unsigned data[8192]; };
__attribute__((aligned(16))) static struct reservation reserve={{0x13579bdf,0x2468ace0,0x58425444,0x9fe18765},{0}};
#ifdef TIMING_FIXTURE
struct clock_reservation {unsigned marker[4];volatile unsigned hz;};
static struct clock_reservation clock_data={{0x10293847,0x56473829,0x58425454,0x8ace1357},733333333};
static unsigned elapsed_ms(void) {
    unsigned lo=(unsigned)1400000000000ULL,hi=(unsigned)(1400000000000ULL>>32);
    __asm__ volatile("divl %2":"+a"(lo),"+d"(hi):"m"(clock_data.hz):"cc");
    return lo;
}
#endif
extern unsigned fixture_hook(void);
__asm__(".text\n"
        ".globl _fixture_hook\n"
        "_fixture_hook:\n"
        "movl $0x58425448, %eax\n"
        "call _fixture_target\n"
        "ret\n"
        "_fixture_target:\n"
        "movl $0x1234abcd,%eax\n"
        "ret\n"
        ".byte 0x58,0x42,0x54,0x43,0x41,0x56,0x45,0x21\n"
        ".fill 8192,1,0xcc\n"
        ".byte 0x58,0x42,0x54,0x45,0x4e,0x44,0x21,0x21\n");

int main(void) {
    unsigned first,second,state,enabled,loaded;
 #ifndef MISSING_IMPORT_FIXTURE
    keep[0]=(uintptr_t)XeImageFileName;
    #endif
    keep[1]=(uintptr_t)NtOpenFile;
    keep[2]=(uintptr_t)NtReadFile;
    keep[3]=(uintptr_t)NtClose;
    keep[4]=(uintptr_t)KeGetCurrentIrql;
    XVideoSetMode(640,480,32,REFRESH_DEFAULT);
    debugPrint("XBETUNE INJECTION FIXTURE\n");
    first=fixture_hook();
    second=fixture_hook();
    state=reserve.data[0];enabled=reserve.data[1];loaded=reserve.data[2];
#ifdef RELOCATED_FIXTURE
    /* A relocated diagnostic reports via independent memory readback;
     * this original program does not know its newly allocated state VA. */
    debugPrint("XBT_RELOCATED_ORIGINAL: %s\n",first==0x1234abcd && second==0x1234abcd?"PASS":"FAIL");
#endif
    debugPrint("Original call: %08x / %08x\n",first,second);
    debugPrint("State / value / loaded: %u / %u / %u\n",state,enabled,loaded);
#ifdef TIMING_FIXTURE
    debugPrint("Hz divisor: %u\n",clock_data.hz);
    debugPrint("Elapsed: %u ms\n",elapsed_ms());
    if(first==0x1234abcd && second==0x1234abcd && ((state==0 || (state==2 && !loaded)) && clock_data.hz==733333333 && elapsed_ms()==1909))debugPrint("XBT_TIMING_RESULT: ORIGINAL\n");
    else if(first==0x1234abcd && second==0x1234abcd && state==2 && loaded==1 && clock_data.hz==1400000000 && elapsed_ms()==1000)debugPrint("XBT_TIMING_RESULT: CORRECTED\n");
    else debugPrint("XBT_TIMING_RESULT: FAIL\n");
#else
    if(first!=0x1234abcd || second!=0x1234abcd)debugPrint("XBT_INJECT_RESULT: FAIL target\n");
    else if(state==0 && enabled==0 && loaded==0)debugPrint("XBT_INJECT_RESULT: BASELINE\n");
    else if(state==2 && loaded==1 && enabled<=1)debugPrint("XBT_INJECT_RESULT: PASS %u\n",enabled);
    else if(state==2 && loaded==0 && enabled==0)debugPrint("XBT_INJECT_RESULT: FALLBACK\n");
    else debugPrint("XBT_INJECT_RESULT: FAIL state\n");
#endif
    while(1)Sleep(1000);
    return 0;
}
