# Sourced by the engine's tests: on a processor with two kinds of cores, this shell and all it starts keep to
# the fast ones, or a number says which kind the scheduler happened to take (1.6 times apart)
fast=$(for f in /sys/devices/system/cpu/cpu[0-9]*/cpufreq/cpuinfo_max_freq; do
  [ -r "$f" ] && c=${f#*/cpu/cpu} && echo "${c%%/*} $(cat "$f")"
done | awk '{f[$1] = $2; if ($2 > m) m = $2} END {for (c in f) if (f[c] > 0.85 * m) l = l (l ? "," : "") c; print l}')
[ -n "$fast" ] && taskset -cp "$fast" $$ >/dev/null 2>&1 || true
