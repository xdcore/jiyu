# What the engine's tests share (wg.sh, vmess.sh, mhr.sh), sourced in their namespace: $svc is the service
fails=0
# a desktop's firewall, as ufw's: what comes in is dropped, but the loopback's and the answers
nft -f - <<'RULES'
table inet firewall {
	chain input {
		type filter hook input priority 0; policy drop;
		iif "lo" accept
		ct state established,related accept
	}
}
RULES
check() {
  if sh -c "$2" >/dev/null 2>&1; then echo "ok   $1"; else echo "FAIL $1"; fails=$((fails + 1)); fi
}
ticks() { # CPU time of the service and its engine module, in clock ticks
  for p in $svc $(cat /proc/$svc/task/*/children 2>/dev/null); do
    sed 's/.*) //' "/proc/$p/stat" 2>/dev/null | awk '{print $12 + $13}'
  done | awk '{t += $1} END {print t}'
}
speed() { # MB/s of 300 MB, the middle of five, and the engine's CPU ms for each 100 MB; $1: down or up
  before=$(ticks)
  for i in 1 2 3 4 5; do
    case $1 in
      down) curl -s -m 60 -o /dev/null -w '%{speed_download}\n' "http://203.0.113.80:8080/big" ;;
      up) curl -s -m 60 -o /dev/null -w '%{speed_upload}\n' -H 'Expect:' -T "$work/www/big" "http://203.0.113.80:8081/" ;;
    esac
  done | sort -n | awk 'NR == 3 {printf "%.0f", $1 / 1048576}'
  echo ", CPU ms per 100 MB: $(( ($(ticks) - before) * 1000 / $(getconf CLK_TCK) / 15 ))"
}
line() { # a 100 MB download at $1 Mbit/s, the server's link shaped, as the internet's: the CPU ms it took
  $S tc qdisc add dev v1 root tbf rate "$1mbit" burst 64k latency 30ms || return 0
  before=$(ticks)
  curl -s -m 60 -r 0-99999999 -o /dev/null "http://203.0.113.80:8080/big100"
  echo "$(( ($(ticks) - before) * 1000 / $(getconf CLK_TCK) ))"
  $S tc qdisc del dev v1 root
}
numbers() { # down, up, and a real line's cost
  echo "download MB/s: $(speed down)"
  echo "upload MB/s: $(speed up)"
  echo "100 MB at 200 Mbit/s, CPU ms: $(line 200)"
}
