#!/bin/bash
# UDP_SEGMENT eligibility measurement for issue #44: how much of the send
# stage is consecutive same-peer equal-length plain DATA datagrams. Runs
# three traffic mixes against real daemons in namespaces and reads the
# udpseg counters from the stats files:
#   legacy  - both peers with --no-data-gso, uniform UDP flood: the upper
#             bound, what eligibility looks like without any aggregation
#   normal  - both peers default, uniform UDP flood: aggregation active,
#             what remains for UDP_SEGMENT to coalesce
#   mixed   - both peers default, two parallel floods of different sizes:
#             flow diversity breaking merges, size diversity breaking
#             equal-length runs
#   legacy-tcp - both peers with --no-data-gso, TCP flood: the realistic
#             bulk-traffic case for legacy peers. TCP superframes cannot
#             forward whole to legacy destinations, so the cloud splitter
#             produces uniform-MSS consecutive segments.
# Runtime is about 5 minutes since stats write out every 60 seconds.
set -u

PIDS=
FLOOD_TIME=${FLOOD_TIME:-68}
BASE_PORT=4210

cleanup() {
    for p in $PIDS; do kill "$p" 2>/dev/null; done
    for n in ns1 ns2; do ip netns del "$n" 2>/dev/null; done
    ip link del br0 2>/dev/null
    rm -f /node*.log /stats*.txt
}
trap cleanup EXIT

fail() {
    echo "FAIL: $*"
    for f in /node*.log; do echo "=== $f ==="; tail -15 "$f" 2>/dev/null; done
    exit 1
}

setup_underlay() {
    for n in ns1 ns2; do ip netns add "$n" || fail "cannot create $n"; done
    ip link add br0 type bridge || fail "cannot create bridge"
    ip link set br0 up
    for i in 1 2; do
        ip link add "veth${i}p" type veth peer name "veth${i}r"
        ip link set "veth${i}p" netns "ns${i}"
        ip link set "veth${i}r" master br0
        ip link set "veth${i}r" up
        ip netns exec "ns${i}" ip addr add "192.168.99.$((i + 1))/24" dev "veth${i}p"
        ip netns exec "ns${i}" ip link set "veth${i}p" up
        ip netns exec "ns${i}" ip link set lo up
    done
}

start_pair() {
    # start_pair <port> <extra args for node1> <extra args for node2>
    local n=$1 a1=$2 a2=$3
    ip netns exec ns1 ip tuntap add dev vpn0 mode tun
    ip netns exec ns1 ip addr add 10.0.0.1/24 dev vpn0
    ip netns exec ns1 ip link set vpn0 up
    ip netns exec ns2 ip tuntap add dev vpn0 mode tun
    ip netns exec ns2 ip addr add 10.0.0.2/24 dev vpn0
    ip netns exec ns2 ip link set vpn0 up
    ip netns exec ns1 vpncloud --type tun --device vpn0 --ip 10.0.0.1/24 \
        --listen 192.168.99.2:$n --peer 192.168.99.3:$n --password test123 --algorithm aes256 \
        --no-port-forwarding --stats-file /stats1.txt $a1 >/node1.log 2>&1 &
    PIDS="$PIDS $!"
    ip netns exec ns2 vpncloud --type tun --device vpn0 --ip 10.0.0.2/24 \
        --listen 192.168.99.3:$n --peer 192.168.99.2:$n --password test123 --algorithm aes256 \
        --no-port-forwarding --stats-file /stats2.txt $a2 >/node2.log 2>&1 &
    PIDS="$PIDS $!"
    sleep 2
    local t
    for t in $(seq 15); do
        ip netns exec ns1 ping -c1 -W2 10.0.0.2 >/dev/null 2>&1 && return 0
        sleep 1
    done
    fail "tunnel did not come up"
}

stop_pair() {
    for p in $PIDS; do kill "$p" 2>/dev/null; done
    for p in $PIDS; do wait "$p" 2>/dev/null; done
    PIDS=
    sleep 1
    ip netns exec ns1 ip link del vpn0 2>/dev/null || true
    ip netns exec ns2 ip link del vpn0 2>/dev/null || true
}

# extract the udpseg counter line for the node
read_stats() {
    local f=/stats$1.txt
    [ -r "$f" ] || { echo "no stats file"; return; }
    grep "udpseg:" "$f" | tail -1
}

flood_uniform() {
    ip netns exec ns1 iperf3 -c 10.0.0.2 -p 5201 -u -b 0 -l 1400 -t "$FLOOD_TIME" >/dev/null 2>&1
}

flood_mixed() {
    ip netns exec ns1 iperf3 -c 10.0.0.2 -p 5201 -u -b 0 -l 1400 -t "$FLOOD_TIME" >/dev/null 2>&1 &
    local c1=$!
    ip netns exec ns1 iperf3 -c 10.0.0.2 -p 5202 -u -b 0 -l 700 -t "$FLOOD_TIME" >/dev/null 2>&1
    wait "$c1"
}

flood_tcp() {
    ip netns exec ns1 iperf3 -c 10.0.0.2 -p 5201 -t "$FLOOD_TIME" >/dev/null 2>&1
}

scenario() {
    local name=$1 a1=$2 a2=$3 flood=$4
    echo "=== $name: flooding ${FLOOD_TIME}s (stats write at 60s) ==="
    rm -f /stats1.txt /stats2.txt
    start_pair $BASE_PORT "$a1" "$a2"
    BASE_PORT=$((BASE_PORT + 1))
    ip netns exec ns2 iperf3 -s -p 5201 >/dev/null 2>&1 &
    local srv=$!
    ip netns exec ns2 iperf3 -s -p 5202 >/dev/null 2>&1 &
    local srv2=$!
    "$flood"
    kill $srv $srv2 2>/dev/null
    echo "--- $name node1 (forwarder) udpseg:"
    read_stats 1
    echo "--- $name node2 udpseg:"
    read_stats 2
    stop_pair
}

setup_underlay || fail "underlay setup failed"

scenario legacy "--no-data-gso" "--no-data-gso" flood_uniform
scenario normal "" "" flood_uniform
scenario mixed "" "" flood_mixed
scenario legacy-tcp "--no-data-gso" "--no-data-gso" flood_tcp

echo "DONE"
