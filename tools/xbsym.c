/* xbsym: tiny helper that runs XbSymbolDatabase over a raw XBE and prints one JSON object per detected symbol.
 * Build (GPL-2.0+ like the library it links):  see build_xbsym.sh
 * Usage: xbsym game.xbe  ->  {"lib":"D3D8","name":"D3DDevice_Reset","va":1234,"build":4627} ... */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include "libXbSymbolDatabase.h"

static void on_symbol(const char *lib, uint32_t lib_flag, uint32_t xref, const char *sym, xbaddr addr, uint32_t build) {
    (void)lib_flag; (void)xref;
    printf("{\"lib\":\"%s\",\"name\":\"%s\",\"va\":%u,\"build\":%u}\n", lib, sym, (unsigned)addr, (unsigned)build);
}
static void on_msg(xb_output_message lvl, const char *msg) { (void)lvl; (void)msg; }

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: xbsym game.xbe\n"); return 2; }
    FILE *f = fopen(argv[1], "rb");
    if (!f) { perror("open"); return 2; }
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    unsigned char *buf = (unsigned char *)malloc((size_t)n + 16);
    if (!buf || fread(buf, 1, (size_t)n, f) != (size_t)n) { fprintf(stderr, "read failed\n"); return 2; }
    fclose(f);
    XbSymbolDatabase_SetOutputMessage(on_msg);
    bool ok = XbSymbolScan(buf, on_symbol, true);
    return ok ? 0 : 1;
}
