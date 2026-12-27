#!/bin/sh
# Compares the Go and Rust DHCP services over real sockets, one after the other,
# each on a new veth pair inside a new unprivileged user and network namespace.
# Nothing touches the interfaces of the machine.
#
#   run.sh <go test binary with serve.go.overlay> <netns_server example> <outdir>
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)

if [ "${AGH_NETNS_INSIDE:-}" != 1 ]; then
    GO=$(realpath "$1") RUST=$(realpath "$2")
    mkdir -p "$3"
    OUT=$(realpath "$3")
    host_ns=$(readlink /proc/self/ns/net)
    for side in go rust; do
        AGH_NETNS_INSIDE=1 AGH_HOST_NS="$host_ns" SIDE=$side GO="$GO" RUST="$RUST" \
            OUT="$OUT" unshare -Urnm sh "$HERE/run.sh"
    done
    for f in frames requests check leases; do
        diff -u "$OUT/go.$f" "$OUT/rust.$f"
    done
    echo "frames: $(grep -c '^eth' "$OUT/go.frames") per side, 0 differences"
    exit 0
fi

# Refuse to configure anything in the namespace of the machine.
[ "$(readlink /proc/self/ns/net)" != "$AGH_HOST_NS" ] || exit 1
mount -t tmpfs tmpfs /run
ip link set lo up
ip netns add client
ip link add srv0 type veth peer name cli0
ip link set cli0 netns client
ip link set srv0 address 02:00:00:00:00:fe
ip netns exec client ip link set cli0 address 02:00:00:00:00:01
ip netns exec client ip link set cli0 promisc on
# No duplicate address detection, so that the addresses work at once.
sysctl -qw net.ipv6.conf.srv0.accept_dad=0
ip netns exec client sysctl -qw net.ipv6.conf.cli0.accept_dad=0
ip addr add 192.0.2.2/24 dev srv0
ip -6 addr add 2001:db8::2/64 dev srv0 nodad
ip link set srv0 up
ip netns exec client ip link set cli0 up
ip netns exec client ip addr add 192.0.2.50/24 dev cli0
# The second address of the range is taken, for the ICMP probe to find.
ip netns exec client ip addr add 192.0.2.101/24 dev cli0
sleep 1

data=$(mktemp -d "$OUT/data.XXXXXX")
export AGH_NETNS_IFACE=srv0 AGH_NETNS_DATA="$data" AGH_NETNS_ICMP=300
mkfifo "$data/stdin"
if [ "$SIDE" = go ]; then
    "$GO" -test.run '^TestOracleServe$' <"$data/stdin" >"$data/log" 2>&1 &
else
    "$RUST" <"$data/stdin" >"$data/log" 2>&1 &
fi
server=$!
exec 3>"$data/stdin"
for _ in $(seq 100); do
    grep -q '^ready' "$data/log" && break
    kill -0 $server || { cat "$data/log"; exit 1; }
    sleep 0.1
done

ip netns exec client python3 "$HERE/client.py" cli0 >"$OUT/$SIDE.frames"

# The other-server check, run by the same implementation on the client side.
python3 "$HERE/sniff.py" srv0 >"$OUT/$SIDE.requests" &
sniffer=$!
sleep 0.3
ip netns exec client env AGH_NETNS_IFACE=cli0 AGH_NETNS_MODE=check \
    GO="$GO" RUST="$RUST" SIDE="$SIDE" sh -c "$(printf '%s\n' \
    'if [ "$SIDE" = go ]; then "$GO" -test.run "^TestOracleServe\$" | grep "^check"; else "$RUST"; fi')" \
    >"$OUT/$SIDE.check"

kill $sniffer
echo >&3
wait $server || { cat "$data/log"; exit 1; }
cp "$data/log" "$OUT/$SIDE.log"
sed -E 's/"expires":"[^"]+"/"expires":"T"/g' "$data/leases.json" >"$OUT/$SIDE.leases"
rm -rf "$data"
