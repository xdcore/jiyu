# What the engine's tests share (wg.sh, vmess.sh, mhr.sh), sourced in their namespace: $svc is the service
fails=0
# where the numbers are taken: the site, and what takes uploads (a way may have them in TLS)
web=http://203.0.113.80:8080 sink=http://203.0.113.80:8081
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
# SPOOF=: a mode of the spoof for every connect (examples/probe.rs), and a filter before the server that resets each TLS over TCP
# with no web request before it
[ -z "${SPOOF:-}" ] || $S nft -f - <<'RULES'
table ip spoofed {
	set ok { type ipv4_addr . inet_service . inet_service; flags dynamic, timeout; timeout 1h; }
	counter after { }
	counter without { }
	counter samples { }
	chain input {
		type filter hook input priority -5; policy accept;
		# as the first router on a real way does: the spoof's samples of the kernel's packets end there
		iifname "v1" ip ttl 1 counter name "samples" drop
		iifname "v1" meta l4proto tcp @ih,0,40 0x474554202f add @ok { ip saddr . tcp sport . tcp dport } accept
		iifname "v1" meta l4proto tcp @ih,0,24 0x160301 ip saddr . tcp sport . tcp dport @ok counter name "after" accept
		iifname "v1" meta l4proto tcp @ih,0,24 0x160301 counter name "without" reject with tcp reset
	}
}
RULES
spoofed() { # at the end: every TLS had one
  [ -n "${SPOOF:-}" ] || return 0
  $S nft list counters table ip spoofed | tr -d '\n\t' >"$work/spoofed"; echo "the spoof's filter: $(cat "$work/spoofed")"
  check "every TLS came after the spoof's request" "grep -q 'after {[ ]*packets [1-9]' $work/spoofed && grep -q 'without {[ ]*packets 0 ' $work/spoofed"
}
check() {
  if sh -c "$2" >/dev/null 2>&1; then echo "ok   $1"; else echo "FAIL $1"; fails=$((fails + 1)); fi
}
whole() { # $1: its name, $2: the site; $3 connections down at once and $4 up, three files of 100 MB each, every byte
  # looked at: the packets joined and split, and the threads that come and go meanwhile
  [ -s "$work/www/random100" ] || head -c 100000000 /dev/urandom >"$work/www/random100"
  want=$(sha256sum <"$work/www/random100") pids=
  crc="100000000 $(python3 -I -c 'import sys, zlib; print(zlib.crc32(open(sys.argv[1], "rb").read()))' "$work/www/random100")"
  rm -f "$work/broken"
  for i in $(seq "$3"); do
    (for k in 1 2 3; do [ "$(curl -gs -m 60 "http://$2:8080/random100" | sha256sum)" = "$want" ] || echo down >>"$work/broken"; done) & pids="$pids $!"
  done
  wait $pids
  pids=
  for i in $(seq "$4"); do
    (for k in 1 2 3; do [ "$(curl -gs -m 60 -H 'Expect:' -T "$work/www/random100" "http://$2:8081/check")" = "$crc" ] || echo up >>"$work/broken"; done) & pids="$pids $!"
  done
  wait $pids
  if [ -e "$work/broken" ]; then echo "FAIL $1: $(sort "$work/broken" | uniq -c | tr -s ' \n' ' ')"; fails=$((fails + 1)); else echo "ok   $1"; fi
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
      down) curl -s -m 60 -o /dev/null -k -w '%{speed_download}\n' "$web/big" ;;
      up) curl -s -m 60 -o /dev/null -w '%{speed_upload}\n' -H 'Expect:' -k -T "$work/www/big" "$sink/" ;;
    esac
  done | sort -n | awk 'NR == 3 {printf "%.0f", $1 / 1048576}'
  echo ", CPU ms per 100 MB: $(( ($(ticks) - before) * 1000 / $(getconf CLK_TCK) / 15 ))"
}
line() { # a 100 MB download at $1 Mbit/s, the server's link shaped, as the internet's: the CPU ms it took
  $S tc qdisc add dev v1 root tbf rate "$1mbit" burst 64k latency 30ms || return 0
  before=$(ticks)
  curl -sk -m 60 -r 0-99999999 -o /dev/null "$web/big100" || echo "failed: "
  echo "$(( ($(ticks) - before) * 1000 / $(getconf CLK_TCK) ))"
  $S tc qdisc del dev v1 root
}
many() { # MB/s of eight 900 MB downloads at once, all together, and the engine's CPU ms for each 100 MB
  before=$(ticks) began=$(date +%s%N) pids=
  for i in 1 2 3 4 5 6 7 8; do curl -sk -m 60 -o /dev/null -o /dev/null -o /dev/null "$web/big" "$web/big" "$web/big" & pids="$pids $!"; done
  wait $pids
  echo "$(( 7200000 / (($(date +%s%N) - began) / 1000000) )), CPU ms per 100 MB: $(( ($(ticks) - before) * 1000 / $(getconf CLK_TCK) / 72 ))"
}
numbers() { # down, up, many, and a real line's cost
  echo "download MB/s: $(speed down)"
  echo "upload MB/s: $(speed up)"
  echo "8 downloads MB/s: $(many)"
  echo "100 MB at 200 Mbit/s, CPU ms: $(line 200)"
}
memory() { # $1: the site; the service's memory with many connections open, twice: the second time nothing should grow
  for count in 200 200; do
    echo "memory MB: $(python3 -I "$helpers" held "$1" 8082 $count "$(cat /proc/$svc/task/*/children | awk -v s="$svc" '{print $1} END {if (!NR) print s}' | head -1)")"
  done
}
