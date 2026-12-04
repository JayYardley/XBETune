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
    int a,b,c,pass,hs,hu,hi,he,hm;
    xbt_memory memory;
    xbt_hardware editor={1400000000,128,250000000,1};
    xbt_hardware stock={0,0,0,0},upgraded={0,0,0,0},invalid={1400000000,128,250000000,1};
    XVideoSetMode(640,480,32,REFRESH_DEFAULT);
    debugPrint("XBETUNE RUNTIME PROBE\n");
    a=xbt_load_enabled(&k,positive_blob,sizeof(positive_blob),config_path,sizeof(config_path),scratch,sizeof(scratch),&positive);
    b=xbt_load_enabled(&k,negative_blob,sizeof(negative_blob),config_path,sizeof(config_path),scratch,sizeof(scratch),&negative);
    c=xbt_load_enabled(&k,missing_blob,sizeof(missing_blob),config_path,sizeof(config_path),scratch,sizeof(scratch),&missing);
    hs=xbt_load_hardware(&k,stock_blob,sizeof(stock_blob),config_path,sizeof(config_path),scratch,sizeof(scratch),&stock);
    hu=xbt_load_hardware(&k,upgraded_blob,sizeof(upgraded_blob),config_path,sizeof(config_path),scratch,sizeof(scratch),&upgraded);
    hi=xbt_load_hardware(&k,invalid_blob,sizeof(invalid_blob),config_path,sizeof(config_path),scratch,sizeof(scratch),&invalid);
    he=xbt_load_hardware(&k,editor_blob,sizeof(editor_blob),config_path,sizeof(config_path),scratch,sizeof(scratch),&editor);
    hm=xbt_memory_budget((xbt_query_memory)MmQueryStatistics,(xbt_irql)KeGetCurrentIrql,editor.ram_mb,1024,&memory);
    pass=hm==1 && memory.total_pages>=8192 && memory.available_pages<=memory.total_pages &&
         memory.budget_pages<=memory.available_pages && memory.budget_pages<=editor.ram_mb*256 &&
         a==1 && positive==1 && b==1 && negative==0 && c==0 && missing==77 &&
         hs==1 && stock.cpu_hz==733333333 && stock.ram_mb==64 && stock.gpu_hz==233000000 && stock.timing_mode==0 &&
         hu==1 && upgraded.cpu_hz==1400000000 && upgraded.ram_mb==128 && upgraded.gpu_hz==233000000 && upgraded.timing_mode==1 &&
         hi==0 && invalid.cpu_hz==733333333 && invalid.ram_mb==64 && invalid.gpu_hz==233000000 && invalid.timing_mode==0;
    debugPrint("Enabled:  %d / %u (expected 1 / 1)\n",a,positive);
    debugPrint("Disabled: %d / %u (expected 1 / 0)\n",b,negative);
    debugPrint("Missing:  %d / %u (expected 0 / 77)\n",c,missing);
    debugPrint("Stock declaration: %d / %u Hz\n",hs,stock.cpu_hz);
    debugPrint("Upgrade declaration: %d / %u Hz\n",hu,upgraded.cpu_hz);
    debugPrint("Invalid declaration fallback: %d / %u Hz\n",hi,invalid.cpu_hz);
    debugPrint("XBT_PROBE_RESULT: %s\n",pass?"PASS":"FAIL");
    debugPrint("EDITOR: %d / %u Hz / %u MB\n",he,editor.cpu_hz,editor.ram_mb);
    debugPrint("GPU: %u Hz / Timing: %u\n",editor.gpu_hz,editor.timing_mode);
    debugPrint("RAM pages: %u / Free: %u\n",memory.total_pages,memory.available_pages);
    debugPrint("Budget: %u pages / Status: %d\n",memory.budget_pages,hm);
    DbgPrint("XBT_PROBE_RESULT: %s; %d/%u %d/%u %d/%u\n",pass?"PASS":"FAIL",a,positive,b,negative,c,missing);
    while(1)Sleep(1000);
    return 0;
}
