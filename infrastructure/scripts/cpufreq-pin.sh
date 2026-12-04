#!/usr/bin/env bash
# Pin (or restore) the CPU frequency for benchmark runs (EXP-001b). Needs root.
#
#   sudo infrastructure/scripts/cpufreq-pin.sh pin [KHZ]   # default 2600000 (i7-9750H base)
#   sudo infrastructure/scripts/cpufreq-pin.sh restore
#   infrastructure/scripts/cpufreq-pin.sh status
#
# What `pin` changes (intel_pstate, all CPUs; nothing persists across a reboot):
#   intel_pstate/no_turbo            -> 1 (turbo off)
#   cpu*/cpufreq/scaling_governor    -> performance
#   cpu*/cpufreq/energy_performance_preference -> performance
#   cpu*/cpufreq/scaling_min_freq = scaling_max_freq -> KHZ
# The previous values are saved in /run/qorion-cpufreq.saved and written back by `restore`.
set -euo pipefail

SAVE=/run/qorion-cpufreq.saved
CPUS=(/sys/devices/system/cpu/cpu[0-9]*/cpufreq)
PSTATE=/sys/devices/system/cpu/intel_pstate

status() {
  echo "driver:    $(cat "${CPUS[0]}/scaling_driver")"
  echo "no_turbo:  $(cat "$PSTATE/no_turbo" 2>/dev/null || echo n/a)"
  for c in "${CPUS[@]}"; do
    n=${c%/cpufreq}; n=${n##*/}
    printf '%-6s gov=%-11s epp=%-20s min=%-8s max=%-8s cur=%s\n' "$n" \
      "$(cat "$c/scaling_governor")" "$(cat "$c/energy_performance_preference" 2>/dev/null || echo -)" \
      "$(cat "$c/scaling_min_freq")" "$(cat "$c/scaling_max_freq")" "$(cat "$c/scaling_cur_freq")"
  done
}

need_root() { [[ $EUID -eq 0 ]] || { echo "run as root (sudo)" >&2; exit 1; }; }

case "${1:-status}" in
  pin)
    need_root
    khz=${2:-2600000}
    lo=$(cat "${CPUS[0]}/cpuinfo_min_freq"); hi=$(cat "${CPUS[0]}/cpuinfo_max_freq")
    (( khz >= lo && khz <= hi )) || { echo "KHZ must be in [$lo, $hi]" >&2; exit 1; }
    if [[ ! -e $SAVE ]]; then
      {
        echo "no_turbo $(cat "$PSTATE/no_turbo")"
        for c in "${CPUS[@]}"; do
          echo "$c $(cat "$c/scaling_governor") $(cat "$c/energy_performance_preference") $(cat "$c/scaling_min_freq") $(cat "$c/scaling_max_freq")"
        done
      } > "$SAVE"
    fi
    echo 1 > "$PSTATE/no_turbo"
    for c in "${CPUS[@]}"; do
      echo performance > "$c/scaling_governor"
      # EPP is fixed to "performance" by the performance governor; writing it may be refused.
      echo performance > "$c/energy_performance_preference" 2>/dev/null || true
      # order matters: never set min above the current max
      if (( khz > $(cat "$c/scaling_max_freq") )); then
        echo "$khz" > "$c/scaling_max_freq"; echo "$khz" > "$c/scaling_min_freq"
      else
        echo "$khz" > "$c/scaling_min_freq"; echo "$khz" > "$c/scaling_max_freq"
      fi
    done
    status
    ;;
  restore)
    need_root
    [[ -e $SAVE ]] || { echo "nothing saved ($SAVE)"; exit 0; }
    # turbo back on first, so that the original maximum frequency is accepted again
    awk '$1=="no_turbo"{print $2}' "$SAVE" > "$PSTATE/no_turbo"
    while read -r path gov epp min max; do
      if [[ $path == no_turbo ]]; then continue; fi
      echo "$gov" > "$path/scaling_governor"
      echo "$epp" > "$path/energy_performance_preference" 2>/dev/null || true
      echo "$min" > "$path/scaling_min_freq"   # min first: we are lowering it
      echo "$max" > "$path/scaling_max_freq"
    done < "$SAVE"
    rm -f "$SAVE"
    status
    ;;
  status) status ;;
  *) echo "usage: $0 pin [KHZ] | restore | status" >&2; exit 2 ;;
esac
