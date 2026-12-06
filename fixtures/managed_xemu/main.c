/* XBETune original public homebrew firmware qualification fixture. */
#include <windows.h>
#include <xboxkrnl/xboxkrnl.h>
#include <hal/video.h>
#include <stdint.h>

static volatile uint32_t result[12] = {0x4f425458,0x50534f58,0,0,0,0,0,0,0,0,0,0x51454e44};
int main(void) {
    MM_STATISTICS stats = {0};
    stats.Length = sizeof(stats);
    result[2] = (uint32_t)MmQueryStatistics(&stats);
    result[3] = stats.TotalPhysicalPages;
    result[4] = stats.AvailablePages;
    result[5] = XVideoGetEncoderSettings();
    result[6] = XVideoSetMode(640,480,32,REFRESH_DEFAULT);
    result[7] = XVideoSetMode(1280,720,32,REFRESH_DEFAULT);
    VIDEO_MODE mode = XVideoGetMode();
    result[8] = mode.width;
    result[9] = mode.height;
    result[10] = 0x58425421;
    while (1) Sleep(1000);
    return 0;
}
