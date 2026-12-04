/* Original homebrew: actual XBE-to-XBE quick reboot, not root substitution. */
#include <xboxkrnl/xboxkrnl.h>
#include <hal/debug.h>
#include <hal/video.h>
#include <windows.h>
#include <string.h>
#include "ini_reader.c"
#include "fixture.h"

static char scratch[16385], config_path[2049];

static void finish(const char *message) {
    debugPrint("%s\n",message);
    while(1)Sleep(1000);
}
static void launch_next(const char *path, unsigned count) {
    if(!LaunchDataPage)LaunchDataPage=MmAllocateContiguousMemory(4096);
    if(!LaunchDataPage)finish("CHAIN FAIL allocation");
    memset(LaunchDataPage,0,4096);
    LaunchDataPage->Header.dwLaunchDataType=LDT_TITLE;
    strcpy(LaunchDataPage->Header.szLaunchPath,path);
    LaunchDataPage->LaunchData[0]=0x58;
    LaunchDataPage->LaunchData[1]=0x42;
    LaunchDataPage->LaunchData[2]=(unsigned char)count;
    MmPersistContiguousMemory(LaunchDataPage,4096,TRUE);
    HalReturnToFirmware(HalQuickRebootRoutine);
}
int main(void) {
    xbt_kernel k={(const xbt_string *)XeImageFileName,(xbt_open)NtOpenFile,(xbt_read)NtReadFile,(xbt_close)NtClose,(xbt_irql)KeGetCurrentIrql};
    u32 v=77;
    int ok;
    XVideoSetMode(640,480,32,REFRESH_DEFAULT);
    debugPrint("XBETUNE CHAIN STAGE %d\n",STAGE);
    debugPrint("Image: %.*s\n",(int)XeImageFileName->Length,XeImageFileName->Buffer);
    if(STAGE && (!LaunchDataPage || LaunchDataPage->Header.dwLaunchDataType!=LDT_TITLE ||
       LaunchDataPage->LaunchData[0]!=0x58 || LaunchDataPage->LaunchData[1]!=0x42 ||
       LaunchDataPage->LaunchData[2]!=STAGE))finish("CHAIN FAIL launch context");
    ok=xbt_load_enabled(&k,fixture_blob,sizeof(fixture_blob),config_path,sizeof(config_path),scratch,sizeof(scratch),&v);
    debugPrint("INI: %d / %u expected 1 / %d\n",ok,v,EXPECTED);
    if(!ok || v!=EXPECTED)finish("CHAIN FAIL configuration");
    if(STAGE<2) {
        debugPrint("Launching next XBE...\n");
        Sleep(1500);
        launch_next(NEXT_PATH,STAGE+1);
    }
    finish("XBT_CHAIN_RESULT: PASS 3/3");
    return 0;
}
