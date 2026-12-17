#!/bin/bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${BOX:?set BOX to the tagged binary}" "${ORIGINAL:?set ORIGINAL to the upstream static binary}"
work=$(mktemp -d)
ln -s "$(realpath "$BOX")" "$work/box"
ln -s "$(realpath "$ORIGINAL")" "$work/original"
cd "$work"
echo "Test logs: $work"
# Without a direct outbound the server cannot route, and the client's SOCKS
# listener never comes up, so both configs carry one.
python3 "$here/gen.py" -o direct
a=kcpa$$; b=kcpb$$
ip netns add "$a"
trap 'for ns in "$a" "$b";do ip netns pids "$ns" 2>/dev/null | xargs -r kill; ip netns del "$ns" 2>/dev/null || true;done' EXIT
ip netns add "$b"
ip link add va$$ netns "$a" type veth peer name vb$$ netns "$b"
for ns in "$a" "$b"; do
 if [ "$ns" = "$a" ];then dev=va$$;id=1;else dev=vb$$;id=2;fi
 ip -n "$ns" link set "$dev" name eth0
 ip -n "$ns" addr add 192.0.2.$id/24 dev eth0
 ip -n "$ns" link set eth0 up
 ip -n "$ns" link set lo up
 # Without a default route the network manager reports "missing default
 # interface" and never starts the endpoint.
 ip -n "$ns" route add default via 192.0.2.$((3-id)) dev eth0
 ip netns exec "$ns" iptables -A OUTPUT -p tcp --tcp-flags RST RST -o eth0 -j DROP
done
ip netns exec "$a" ping -c1 192.0.2.2 >/dev/null
ip netns exec "$b" python3 "$here/echo.py" &
sleep .2
for pair in ${PAIRS:-oo nn no on nn oo oo nn nn oo oo nn};do
 echo "=== $pair ==="
 for ns in "$b" "$a";do
  if [ "$ns" = "$b" ];then role=server; kind=${pair:1:1};else role=client;kind=${pair:0:1};fi
  if [ "$kind" = o ];then cmd="./original $role -c $role.yaml";else cmd="./box run -c $role.json";fi
  ip netns exec "$ns" $cmd >"$pair.$role.log" 2>&1 &
  if [ "$ns" = "$b" ];then srv=$!;else cli=$!;fi
  sleep .35
 done
 ip netns exec "$a" timeout 30 python3 "$here/bench.py"
 kill "$cli" "$srv" 2>/dev/null || true
 wait "$cli" 2>/dev/null || true
 wait "$srv" 2>/dev/null || true
done
