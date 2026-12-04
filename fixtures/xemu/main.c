/* Original homebrew test fixture, not a commercial XBE or patch.
 * The same runtime reader source is copied here during the build.
 */
#include <xboxkrnl/xboxkrnl.h>
#include <hal/debug.h>
#include <hal/video.h>
#include <windows.h>
#include "ini_reader.c"
#include "fixture_descriptors.h"

static char scratch[16385];
static char config_path[2049];

int main(void) {
    xbt_kernel k={
        (const xbt_string *)XeImageFileName,
        (xbt_open)NtOpenFile,
        (xbt_read)NtReadFile,
        (xbt_close)NtClose,
        (xbt_irql)KeGetCurrentIrql
    };
    u32 positive=77,negative=77,missing=77;
    int a,b,c,pass;
    XVideoSetMode(640,480,32,REFRESH_DEFAULT);
    debugPrint("XBETUNE RUNTIME PROBE\n");
    a=xbt_load_enabled(&k,positive_blob,sizeof(positive_blob),config_path,sizeof(config_path),scratch,sizeof(scratch),&positive);
    b=xbt_load_enabled(&k,negative_blob,sizeof(negative_blob),config_path,sizeof(config_path),scratch,sizeof(scratch),&negative);
    c=xbt_load_enabled(&k,missing_blob,sizeof(missing_blob),config_path,sizeof(config_path),scratch,sizeof(scratch),&missing);
    pass=a==1 && positive==1 && b==1 && negative==0 && c==0 && missing==77;
    debugPrint("Enabled:  %d / %u (expected 1 / 1)\n",a,positive);
    debugPrint("Disabled: %d / %u (expected 1 / 0)\n",b,negative);
    debugPrint("Missing:  %d / %u (expected 0 / 77)\n",c,missing);
    debugPrint("XBT_PROBE_RESULT: %s\n",pass?"PASS":"FAIL");
    DbgPrint("XBT_PROBE_RESULT: %s; %d/%u %d/%u %d/%u\n",pass?"PASS":"FAIL",a,positive,b,negative,c,missing);
    while(1)Sleep(1000);
    return 0;
}
