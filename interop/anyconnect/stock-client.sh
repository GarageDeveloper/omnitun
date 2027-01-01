#!/bin/sh
# The stock openconnect client on a scenario of run.sh, to check the bench
# itself: stock-client.sh PORT TARGET DURATION [openconnect options], the
# answers to its questions on standard input. Pings TARGET through the
# tunnel; what the server pushed goes to the output.
port=$1 target=$2 duration=$3
shift 3
cat >/tmp/answers
cat >/tmp/script <<'S'
#!/bin/sh
env | grep -E "^(INTERNAL_IP4_(ADDRESS|MTU|DNS)|CISCO_(SPLIT|DEF_DOMAIN|SPLIT_DNS)[A-Z0-9_]*)=" | sort
[ "$reason" = connect ] || exit 0
ip link set dev "$TUNDEV" up mtu "$INTERNAL_IP4_MTU"
ip addr add "$INTERNAL_IP4_ADDRESS/32" dev "$TUNDEV"
ip route add 10.0.0.0/8 dev "$TUNDEV"
S
chmod +x /tmp/script
openconnect --cafile "${CAFILE:-/pki/ca.pem}" --script /tmp/script --non-inter --passwd-on-stdin "$@" \
    "https://vpn.omnitun.test:$port" </tmp/answers >/tmp/log 2>&1 &
pid=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do
    sleep 1
    kill -0 $pid 2>/dev/null || break
    ip link show tun0 2>/dev/null | grep -q LOWER_UP && break
done
status=1
if kill -0 $pid 2>/dev/null; then
    count=$((duration > 0 ? duration : 3))
    ping -c $count -W 2 "$target" >/tmp/ping
    status=$?
    tail -3 /tmp/ping
    kill -INT $pid
fi
wait $pid
cat /tmp/log
exit $status
