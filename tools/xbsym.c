/* xbsym: tiny helper that runs XbSymbolDatabase over a raw XBE and prints one JSON object per detected symbol.
 * Build against pinned XbSymbolDatabase (MIT, see upstream LICENSE).
 * Usage: xbsym game.xbe  ->  {"lib":"D3D8","name":"D3DDevice_Reset","va":1234,"build":4627} ... */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <wchar.h>
#include "libXbSymbolDatabase.h"

static void on_symbol(const char *lib, uint32_t lib_flag, uint32_t xref, const char *sym, xbaddr addr, uint32_t build, uint32_t type, uint32_t call_type, uint32_t param_count, const XbSDBSymbolParam *params) {
    (void)lib_flag; (void)xref; (void)type; (void)call_type; (void)param_count; (void)params;
    printf("{\"lib\":\"%s\",\"name\":\"%s\",\"va\":%u,\"build\":%u}\n", lib, sym, (unsigned)addr, (unsigned)build);
}
static void on_msg(xb_output_message lvl, const char *msg) { (void)lvl; (void)msg; }

#ifdef _WIN32
int wmain(int argc, wchar_t **argv) {
    if (argc == 2 && wcscmp(argv[1], L"--version")==0) {
#else
int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--version")==0) {
#endif
        printf("XbSymbolDatabase %u (20eced544726f5558c5a408458f38a086cc4e543)\n", XbSDB_LibraryVersion());
        return 0;
    }
    bool protocol = false;
#ifdef _WIN32
    if (argc == 4 && wcscmp(argv[2], L"--output")==0) {
        FILE *redirected = NULL;
        if (_wfreopen_s(&redirected, argv[3], L"wb", stdout) != 0 || !redirected) return 2;
        protocol = true;
    }
#else
    if (argc == 4 && strcmp(argv[2], "--output")==0) {
        if (!freopen(argv[3], "wb", stdout)) return 2;
        protocol = true;
    }
#endif
    if (argc != 2 && !protocol) { fprintf(stderr, "usage: xbsym game.xbe [--output file]\n"); return 2; }
    if (protocol) puts("XBT-SYMBOLS 20eced544726f5558c5a408458f38a086cc4e543");
#ifdef _WIN32
    FILE *f = NULL;
    if (_wfopen_s(&f, argv[1], L"rb") != 0) return 2;
#else
    FILE *f = fopen(argv[1], "rb");
#endif
    if (!f) { perror("open"); return 2; }
    if (fseek(f, 0, SEEK_END)) { fclose(f); return 2; }
    long n = ftell(f);
    if (n < 0x178 || n > 64L*1024*1024 || fseek(f, 0, SEEK_SET)) { fclose(f); return 2; }
    unsigned char *buf = (unsigned char *)calloc(1, (size_t)n + 16);
    if (!buf || fread(buf, 1, (size_t)n, f) != (size_t)n) { fprintf(stderr, "read failed\n"); free(buf); fclose(f); return 2; }
    fclose(f);
    if (buf[0]!='X' || buf[1]!='B' || buf[2]!='E' || buf[3]!='H') { free(buf); return 2; }
    XbSDB_SetOutputMessage(on_msg);
    bool ok = XbSDB_Scan(buf, on_symbol, true);
    free(buf);
    if (protocol && ok) puts("XBT-SYMBOLS-COMPLETE");
    if (fflush(stdout) || ferror(stdout)) return 1;
    return ok ? 0 : 1;
}
