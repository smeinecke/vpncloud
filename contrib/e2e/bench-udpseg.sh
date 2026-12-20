#!/bin/bash
# Before/after benchmark for the UDP_SEGMENT prototype (#51): measures
# forwarding throughput, CPU cost per delivered byte, and latency under
# load for TCP and UDP traffic directed at a legacy peer, which is the
# traffic the offload serves. The outer driver mounts different daemon
# binaries over /usr/local/bin/vpncloud and runs this once per binary.
# Runtime is about 3 minutes per binary.
set -u

PIDS=
FLOOD_TIME=${FLOOD_TIME:-60}
PORT=4210

cleanup() {
    for p in $PIDS; do kill "$p" 2>/dev/null; done
    for n in ns1 ns2; do ip netns del "$n" 2>/dev/null; done
    ip link del br0 2>/dev/null
    rm -f /node*.log /bench-*.txt
}
trap cleanup EXIT

fail() {
    echo "FAIL: $*"
    for f in /node*.log; do echo "=== $f ==="; tail -15 "$f" 2>/dev/null; done
    exit 1
}

for n in ns1 ns2; do ip netns add "$n" || fail "cannot create $n"; done
ip link add br0 type bridge || fail "cannot create bridge"
ip link set br0 mtu 9000
ip link set br0 up
for i in 1 2; do
    ip link add "veth${i}p" type veth peer name "veth${i}r"
    ip link set "veth${i}p" netns "ns${i}"
    ip link set "veth${i}r" master br0
    ip link set "veth${i}r" mtu 9000
    ip link set "veth${i}r" up
    ip netns exec "ns${i}" ip addr add "192.168.99.$((i + 1))/24" dev "veth${i}p"
    ip netns exec "ns${i}" ip link set "veth${i}p" mtu 9000
    ip netns exec "ns${i}" ip link set "veth${i}p" up
    ip netns exec "ns${i}" ip link set lo up
done

for n in 1 2; do
    ip netns exec "ns$n" ip tuntap add dev vpn0 mode tun
    ip netns exec "ns$n" ip addr add "10.0.0.$n/24" dev vpn0
    ip netns exec "ns$n" ip link set vpn0 up
done

# both peers legacy so traffic travels as plain datagrams, the case the
# offload serves
ip netns exec ns1 vpncloud --type tun --device vpn0 --ip 10.0.0.1/24 \
    --listen 192.168.99.2:$PORT --peer 192.168.99.3:$PORT --password testbench --algorithm aes256 \
    --no-port-forwarding --no-data-gso --stats-file /stats1.txt >/node1.log 2>&1 &
PIDS="$PIDS $!"
ip netns exec ns2 vpncloud --type tun --device vpn0 --ip 10.0.0.2/24 \
    --listen 192.168.99.3:$PORT --peer 192.168.99.2:$PORT --password testbench --algorithm aes256 \
    --no-port-forwarding --no-data-gso >/node2.log 2>&1 &
PIDS="$PIDS $!"
sleep 3
for t in $(seq 15); do
    ip netns exec ns1 ping -c1 -W2 10.0.0.2 >/dev/null 2>&1 && break
    sleep 1
    [ "$t" = 15 ] && fail "tunnel did not come up"
done

fwdpid() {
    # node1 is the sending endpoint whose send path is being measured. The
    # pattern anchors on the process name so the ip-netns-exec wrapper,
    # whose cmdline also carries the arguments, does not match.
    pgrep -f "^vpncloud .*stats1" | head -1
}

cputime() {
    # user+system jiffies of the sending daemon
    awk '{print $14 + $15}' /proc/$(fwdpid)/stat 2>/dev/null || echo 0
}

run_case() {
    local name=$1 proto=$2
    ip netns exec ns2 iperf3 -s -p 5201 >/dev/null 2>&1 &
    local srv=$!
    sleep 0.3
    local c0=$(cputime)
    if [ "$proto" = tcp ]; then
        # latency under load measured concurrently
        ( ip netns exec ns1 ping -c 40 -i 1.2 -W 2 10.0.0.2 > /bench-ping.txt 2>&1 ) &
        local pingp=$!
        ip netns exec ns1 iperf3 -c 10.0.0.2 -p 5201 -t "$FLOOD_TIME" > /bench-iperf.txt 2>&1
        wait $pingp
    else
        ( ip netns exec ns1 ping -c 40 -i 1.2 -W 2 10.0.0.2 > /bench-ping.txt 2>&1 ) &
        local pingp=$!
        ip netns exec ns1 iperf3 -c 10.0.0.2 -p 5201 -u -b 0 -l 1400 -t "$FLOOD_TIME" > /bench-iperf.txt 2>&1
        wait $pingp
    fi
    local c1=$(cputime)
    kill $srv 2>/dev/null
    # iperf prints throughput as e.g. "5.17 Gbits/sec" with the scale
    # embedded in the unit token
    local norm=$(awk '/receiver/ {for(i=1;i<=NF;i++) if ($i ~ /^[KMGT]bits\/sec$/) {v=$(i-1); u=$i}}
        END { if (u ~ /^G/) v=v*1000; else if (u ~ /^K/) v=v/1000; else if (u ~ /^T/) v=v*1000000;
        printf "%.1f", v}' /bench-iperf.txt)
    local cpu_ticks=$((c1 - c0))
    local hz=100
    local cpu_us_per_mbit=$(awk -v t="$cpu_ticks" -v hz="$hz" -v m="$norm" -v s="$FLOOD_TIME" 'BEGIN{
        if (m*s > 0) printf "%.1f", (t/hz)*1000000/(m*s); else print "nan"}')
    local rtt=$(awk -F/ '/rtt|round-trip/ {print $5}' /bench-ping.txt)
    local segline=$(grep udpseg /stats1.txt 2>/dev/null | tail -1 | tr -s ' ')
    echo "RESULT $name throughput_mbps=$norm cpu_us_per_mbit=$cpu_us_per_mbit avg_rtt_ms=$rtt"
    echo "RESULT $name counters: $segline"
    rm -f /stats1.txt
    cp /bench-iperf.txt /bench-iperf-$name.txt 2>/dev/null
}

run_case tcp tcp
run_case udp udp
echo BENCH-DONE
