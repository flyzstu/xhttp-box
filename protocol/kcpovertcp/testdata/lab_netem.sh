#!/bin/bash
# Weak-network check for kcp-over-tcp when the host has no tc: a user-space
# impairer (impairednet/) sits in front of the server, so proxy datagrams cross
# it with delay, jitter, loss and reordering. Every datagram therefore has a
# reply socket of its own, which upstream SOCKS5 associates the same way.
#
#   BOX=/tmp/xhttp-kcp bash protocol/kcpovertcp/testdata/lab_netem.sh
#   IMPAIR="-delay 80ms -jitter 20ms -loss 1 -reorder 25" bash .../lab_netem.sh
#
# Rules live only inside the throwaway namespaces created here.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
: "${BOX:?set BOX to the tagged binary}"
impair=${IMPAIR:--delay 80ms -jitter 20ms -loss 1 -reorder 25}
work=$(mktemp -d)
ln -s "$(realpath "$BOX")" "$work/box"
cd "$work"
echo "Test logs: $work"
echo "Impairment: $impair"
# The client dials the impairer on its own eth0; the impairer forwards to the
# server across the veth.
python3 "$here/gen.py" -o impaired
( cd "$here/../../.." && go build -o "$work/impairednet" ./protocol/kcpovertcp/testdata/impairednet )
a=kcpna$$; b=kcpnb$$
ip netns add "$a"
cli=; srv=; imp=
trap 'kill $cli $srv $imp 2>/dev/null; for ns in "$a" "$b"; do ip netns pids "$ns" | xargs -r kill; ip netns del "$ns"; done' EXIT
ip netns add "$b"
ip link add va$$ netns "$a" type veth peer name vb$$ netns "$b"
for ns in "$a" "$b"; do
	if [ "$ns" = "$a" ]; then dev=va$$; id=1; else dev=vb$$; id=2; fi
	ip -n "$ns" link set "$dev" name eth0
	ip -n "$ns" addr add 192.0.2.$id/24 dev eth0
	ip -n "$ns" link set eth0 up
	ip -n "$ns" link set lo up
	# Not INVALID: the same rule would drop the SOCKS5 single-packet request the
	# client sends before its greeting, because the kernel marks a connection
	# with data before SYN as INVALID.
	ip netns exec "$ns" iptables -A OUTPUT -p tcp --tcp-flags RST RST -o eth0 -j DROP
done
# The client's foreground L2 peer is the impairer on its own eth0.
mac=$(ip -n "$a" -o link show eth0 | awk '{print $17}')
python3 - "$mac" <<'PY'
import json, sys
cfg = json.load(open("client.json"))
for out in cfg["outbounds"]:
    if out["type"] == "kcp-over-tcp":
        out["gateway_mac"] = sys.argv[1]
json.dump(cfg, open("client.json", "w"))
PY
ip netns exec "$a" ping -c1 -W2 192.0.2.2 >/dev/null
ip netns exec "$b" python3 "$here/echo.py" </dev/null >/dev/null 2>&1 &
sleep .2
for pair in ${PAIRS:-nn}; do
	echo "$pair"
	ip netns exec "$a" "./impairednet" -local 192.0.2.1:11000 -remote 192.0.2.2:40443 $impair </dev/null >impairer.log 2>&1 &
	imp=$!
	sleep .3
	if ! kill -0 "$imp" 2>/dev/null; then
		echo "impairer exited:" >&2
		cat impairer.log >&2
		exit 1
	fi
	for ns in "$b" "$a"; do
		if [ "$ns" = "$b" ]; then role=server; else role=client; fi
		ip netns exec "$ns" "./box" run -c "$role.json" </dev/null >"$pair.$role.log" 2>&1 &
		if [ "$ns" = "$b" ]; then srv=$!; else cli=$!; fi
		sleep .35
	done
	timeout 90 ip netns exec "$a" python3 -u "$here/udpbench.py" >bench.log 2>&1 || true
	cat bench.log
	kill "$cli" "$srv" "$imp" 2>/dev/null || true
	wait "$cli" "$srv" "$imp" 2>/dev/null || true
done
