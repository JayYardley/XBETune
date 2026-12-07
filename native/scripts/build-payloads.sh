#!/usr/bin/env bash
set -euo pipefail
tool="$(realpath "$1")"
source="$(realpath "$2")"
out="$(realpath -m "$3")"
mkdir "$out"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
entries=(xbt_load_enabled xbt_load_timing_hz xbt_load_enabled_and_memory
  xbt_load_standard_debug xbt_load_standard_debug_stream xbt_load_standard_debug_overlay
  xbt_load_standard_debug_metrics xbt_load_standard_debug_mode xbt_native_overlay
  xbt_native_overlay_selftest xbt_native_yuy2 xbt_native_live_tick xbt_native_metrics_tick
  xbt_native_metrics_resolved_tick xbt_offline_event)
gcc -m32 -ffreestanding -fno-stack-protector -fno-pic -fno-pie \
  -fno-asynchronous-unwind-tables -fno-unwind-tables -Os -ffunction-sections \
  -fdata-sections -Wall -Wextra -Werror -c "$source" -o "$work/reader.o"
for entry in "${entries[@]}"; do
  for base in 40000 123400 20a00000; do
    printf 'ENTRY(%s)\nSECTIONS { . = 0x%s; .text : { *(.text*) } .rodata : { *(.rodata*) } /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) } }\n' \
      "$entry" "$base" > "$work/reader.ld"
    ld -m elf_i386 --gc-sections --emit-relocs -T "$work/reader.ld" \
      -o "$work/reader.elf" "$work/reader.o"
    objcopy -O binary "$work/reader.elf" "$work/reader.bin"
    if [[ "$base" == 40000 ]]; then
      "$tool" pack "$entry" "$work/reader.elf" "$work/reader.bin" "$source" "$out/$entry.xbtp"
    else
      "$tool" compare "$out/$entry.xbtp" "$base" "$work/reader.elf" "$work/reader.bin"
    fi
  done
done
(cd "$out" && sha256sum -- *.xbtp > SHA256SUMS.txt)
echo "Verified all 15 i386 payload records against two independent links each."
