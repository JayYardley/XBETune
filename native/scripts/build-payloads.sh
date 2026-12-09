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
  xbt_native_metrics_resolved_tick xbt_offline_event xbt_lifetime_record xbt_lifetime_ledger xbt_arena_highwater xbt_device_record xbt_lifetime_ledger_publish xbt_arena_highwater_publish xbt_device_record_publish xbt_probe_request xbt_probe_read xbt_probe_drive xbt_probe_drive_file xbt_probe_drive_ini xbt_probe_drive_run xbt_metrics_tick_publish xbt_device_record_retained xbt_surface_ledger_publish)
gcc -m32 -ffreestanding -fno-stack-protector -fno-pic -fno-pie \
  -fno-asynchronous-unwind-tables -fno-unwind-tables -Os -ffunction-sections \
  -fdata-sections -Wall -Wextra -Werror -c "$source" -o "$work/reader.o"
recorder="$(realpath "$(dirname "$0")/../runtime/lifetime_recorder.c")"
gcc -m32 -ffreestanding -fno-stack-protector -fno-pic -fno-pie \
  -fno-asynchronous-unwind-tables -fno-unwind-tables -Os -ffunction-sections \
  -fdata-sections -mno-sse -mno-mmx -msoft-float -mpreferred-stack-boundary=2 \
  -mincoming-stack-boundary=2 -Wall -Wextra -Werror -c "$recorder" -o "$work/recorder.o"
# Compile the report packer as freestanding i386; not yet an injectable payload.
gcc -m32 -ffreestanding -fno-stack-protector -fno-pic -fno-pie \
  -fno-asynchronous-unwind-tables -fno-unwind-tables -Os -ffunction-sections \
  -fdata-sections -mno-sse -mno-mmx -msoft-float -Wall -Wextra -Werror \
  -c "$(dirname "$recorder")/probe_report.c" -o "$work/probe-report.o"
if [[ -n "$(nm -u "$work/probe-report.o")" ]]; then echo "Unexpected report packer imports" >&2; exit 1; fi
# Compile/link controller with recorder helpers as a freestanding object.
gcc -m32 -ffreestanding -fno-stack-protector -fno-pic -fno-pie \
  -fno-asynchronous-unwind-tables -fno-unwind-tables -Os -ffunction-sections \
  -fdata-sections -mno-sse -mno-mmx -msoft-float -mpreferred-stack-boundary=2 \
  -mincoming-stack-boundary=2 -Wall -Wextra -Werror \
  -c "$(dirname "$recorder")/probe_controller.c" -o "$work/controller.o"
ld -m elf_i386 -r -o "$work/controller-linked.o" "$work/controller.o" "$work/recorder.o"
if [[ -n "$(nm -u "$work/controller-linked.o")" ]]; then echo "Unexpected report controller imports" >&2; exit 1; fi
driver="$(dirname "$recorder")/probe_driver.c"
gcc -m32 -ffreestanding -fno-stack-protector -fno-pic -fno-pie \
  -fno-asynchronous-unwind-tables -fno-unwind-tables -Os -ffunction-sections \
  -fdata-sections -mno-sse -mno-mmx -msoft-float -mpreferred-stack-boundary=2 \
  -mincoming-stack-boundary=2 -Wall -Wextra -Werror -c "$driver" -o "$work/driver.o"
ld -m elf_i386 -r -o "$work/driver-linked.o" "$work/driver.o" "$work/controller-linked.o"
if [[ -n "$(nm -u "$work/driver-linked.o")" ]]; then echo "Unexpected probe driver imports" >&2; exit 1; fi
# Bind all transitive source inputs in the payload source hash.
cat "$driver" "$(dirname "$recorder")/probe_driver.h" "$(dirname "$recorder")/probe_controller.c" "$(dirname "$recorder")/probe_controller.h" "$(dirname "$recorder")/probe_mailbox.h" "$recorder" "$(dirname "$recorder")/surface_ledger.h" > "$work/driver-source"
delivery="$(dirname "$recorder")/probe_delivery.c"
gcc -m32 -ffreestanding -fno-stack-protector -fno-pic -fno-pie \
  -fno-asynchronous-unwind-tables -fno-unwind-tables -Os -ffunction-sections \
  -fdata-sections -mno-sse -mno-mmx -msoft-float -mpreferred-stack-boundary=2 \
  -mincoming-stack-boundary=2 -Wall -Wextra -Werror -c "$delivery" -o "$work/delivery.o"
ld -m elf_i386 -r -o "$work/delivery-linked.o" "$work/delivery.o" "$work/driver-linked.o"
if [[ -n "$(nm -u "$work/delivery-linked.o")" ]]; then echo "Unexpected file delivery imports" >&2; exit 1; fi
cat "$delivery" "$(dirname "$recorder")/probe_delivery.h" "$work/driver-source" > "$work/delivery-source"
ini="$(dirname "$recorder")/probe_ini.c"
gcc -m32 -ffreestanding -fno-stack-protector -fno-pic -fno-pie \
  -fno-asynchronous-unwind-tables -fno-unwind-tables -Os -ffunction-sections \
  -fdata-sections -mno-sse -mno-mmx -msoft-float -mpreferred-stack-boundary=2 \
  -mincoming-stack-boundary=2 -Wall -Wextra -Werror -c "$ini" -o "$work/probe-ini.o"
ld -m elf_i386 -r -o "$work/probe-ini-linked.o" "$work/probe-ini.o" "$work/delivery-linked.o" "$work/reader.o"
if [[ -n "$(nm -u "$work/probe-ini-linked.o")" ]]; then echo "Unexpected INI driver imports" >&2; exit 1; fi
cat "$ini" "$(dirname "$recorder")/probe_ini.h" "$work/delivery-source" "$source" > "$work/probe-ini-source"
metrics="$(dirname "$recorder")/probe_metrics.c"
gcc -m32 -ffreestanding -fno-stack-protector -fno-pic -fno-pie \
  -fno-asynchronous-unwind-tables -fno-unwind-tables -Os -ffunction-sections \
  -fdata-sections -mno-sse -mno-mmx -msoft-float -mpreferred-stack-boundary=2 \
  -mincoming-stack-boundary=2 -Wall -Wextra -Werror -c "$metrics" -o "$work/metrics.o"
ld -m elf_i386 -r -o "$work/metrics-linked.o" "$work/metrics.o" "$work/recorder.o"
if [[ -n "$(nm -u "$work/metrics-linked.o")" ]]; then echo "Unexpected metrics imports" >&2; exit 1; fi
cat "$metrics" "$(dirname "$recorder")/probe_metrics.h" "$(dirname "$recorder")/probe_mailbox.h" "$recorder" > "$work/metrics-source"
cat "$recorder" "$(dirname "$recorder")/surface_ledger.h" > "$work/surface-source"
for entry in "${entries[@]}"; do
  input="$source"; object="$work/reader.o"
  if [[ "$entry" == xbt_lifetime_record || "$entry" == xbt_lifetime_ledger || "$entry" == xbt_arena_highwater || "$entry" == xbt_device_record || "$entry" == xbt_device_record_retained || "$entry" == *_publish || "$entry" == xbt_probe_request || "$entry" == xbt_probe_read ]]; then input="$recorder"; object="$work/recorder.o"; fi
  if [[ "$entry" == xbt_surface_ledger_publish ]]; then input="$work/surface-source"; fi
  if [[ "$entry" == xbt_probe_drive ]]; then input="$work/driver-source"; object="$work/driver-linked.o"; fi
  if [[ "$entry" == xbt_probe_drive_file ]]; then input="$work/delivery-source"; object="$work/delivery-linked.o"; fi
  if [[ "$entry" == xbt_probe_drive_ini || "$entry" == xbt_probe_drive_run ]]; then input="$work/probe-ini-source"; object="$work/probe-ini-linked.o"; fi
  if [[ "$entry" == xbt_metrics_tick_publish ]]; then input="$work/metrics-source"; object="$work/metrics-linked.o"; fi
  for base in 40000 123400 20a00000; do
    printf 'ENTRY(%s)\nSECTIONS { . = 0x%s; .text : { *(.text*) } .rodata : { *(.rodata*) } /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) } }\n' \
      "$entry" "$base" > "$work/reader.ld"
    ld -m elf_i386 --gc-sections --emit-relocs -T "$work/reader.ld" \
      -o "$work/reader.elf" "$object"
    objcopy -O binary "$work/reader.elf" "$work/reader.bin"
    if [[ "$base" == 40000 ]]; then
      "$tool" pack "$entry" "$work/reader.elf" "$work/reader.bin" "$input" "$out/$entry.xbtp"
    else
      "$tool" compare "$out/$entry.xbtp" "$base" "$work/reader.elf" "$work/reader.bin"
    fi
  done
done
(cd "$out" && sha256sum -- *.xbtp > SHA256SUMS.txt)
echo "Verified all 31 i386 payload records against two independent links each."
