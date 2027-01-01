#!/bin/sh
# Runs the AnyConnect engine against ocserv in Docker: every scenario of
# profiles.toml (or those named as arguments) connects, pings the server
# through the tunnel and disconnects; reject-* scenarios must fail with the
# expected error. Keep the server with KEEP=1, the logs of the scenarios
# that passed with KEEP_LOGS=1.
#
# CLIENT=openconnect runs the scenarios it can with the stock openconnect
# client (stock-client.sh) instead of the interop example: it checks the
# bench itself.
set -u
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
image=omnitun-anyconnect-ocserv
server=omnitun-anyconnect-server
network=omnitun-anyconnect-net
client=${CLIENT:-omnitun}

case $client in
omnitun)
    echo "building the Linux client..."
    docker run --rm -v "$root:/src:ro" -v omnitun-anyconnect-cargo:/usr/local/cargo/registry -w /src \
        -v omnitun-anyconnect-target:/target -e CARGO_TARGET_DIR=/target -e CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}" \
        rust:1-alpine sh -c 'apk add -q musl-dev >/dev/null &&
            cargo build -q --locked -p vpn-anyconnect --example anyconnect-interop' || exit 1
    ;;
openconnect) ;;
*)
    echo "CLIENT must be omnitun or openconnect" >&2
    exit 2
    ;;
esac

docker build -q -t "$image" "$here" >/dev/null || exit 1
IMAGE=$image "$here/make-pki.sh" || exit 1
docker network inspect "$network" >/dev/null 2>&1 || docker network create "$network" >/dev/null || exit 1
cleanup() {
    [ "${KEEP:-0}" = 1 ] && return
    docker rm -f "$server" >/dev/null 2>&1
    docker network rm "$network" >/dev/null 2>&1
}
trap cleanup EXIT
docker rm -f "$server" >/dev/null 2>&1
docker run -d --name "$server" --network "$network" --network-alias vpn.omnitun.test --cap-add NET_ADMIN \
    --device /dev/net/tun -v "$here/pki:/pki:ro" "$image" >/dev/null || exit 1
sleep 3

# What each scenario needs besides its profile: the server instance, the
# address to ping, what the server must have pushed (INTEROP_EXPECT), how
# long to keep the tunnel up, a line expected in the client's output and
# one in the server's log, what to do to the server meanwhile, and for
# reject-* the error the client must report. `stock` are the options of
# the stock client, `answers` what it reads; without them it skips the
# scenario.
scenario() {
    n= target= expect= duration=0 flood=0 output= server_log= meanwhile= refused= trust=0 count=
    password=alice-password code=000000 group=admins stock= answers="alice-password"
    user="--user alice"
    case $1 in
    password) n=1 stock=$user expect="full-tunnel dns=10.9.1.53 domain=omnitun.test" server_log="user disconnected" ;;
    ask-username) n=1 ;;
    flood) n=1 flood=5000 ;;
    dtls) n=1 stock=$user duration=10 output="packets go over DTLS" ;;
    dtls-flood) n=1 duration=3 flood=5000 output="packets go over DTLS" ;;
    dtls-lost) n=15 duration=45 output="packets go over TLS again" meanwhile=no-udp ;;
    # ocserv asks for them 10 s later than those of TLS.
    dtls-rekey) n=16 duration=35 output="new DTLS keys" ;;
    tls-only) n=14 stock=$user ;;
    otp) n=2 code=next ;;
    group-profile) n=3 expect="route=10.97.0.0/16" ;;
    group-asked) n=3 expect="route=10.97.0.0/16" output="choices: Staff members, Administrators" ;;
    group-url) n=3 stock="$user --authgroup Administrators" expect="route=10.97.0.0/16" ;;
    certificate-rsa) n=4 stock="-c /pki/client-rsa.pem -k /pki/client-rsa.key" ;;
    certificate-p256) n=4 stock="-c /pki/client-p256.pem -k /pki/client-p256.key" ;;
    certificate-password) n=5 stock="$user -c /pki/client-rsa.pem -k /pki/client-rsa.key" ;;
    split)
        n=6 stock=$user target=10.99.0.1
        expect="route=10.99.0.0/16 route=10.98.7.0/24 exclude=10.99.200.0/24 dns=10.9.6.53 dns=10.9.6.54"
        expect="$expect domain=omnitun.test domain=corp.example"
        ;;
    rekey-tls12) n=7 stock=$user duration=50 output="new tunnel connection for new keys" count=2 ;;
    rekey-tls13) n=8 stock=$user duration=50 output="new TLS keys" count=2 ;;
    rekey-new-tunnel) n=9 stock=$user duration=50 output="new tunnel connection for new keys" count=2 ;;
    rekey-certificate) n=13 duration=50 output="new tunnel connection for new keys" count=2 ;;
    connection-lost) n=10 stock=$user duration=20 output="session resumed" meanwhile=drop ;;
    pinned) n=11 ;;
    trusted) n=11 trust=1 output="certificate to trust" ;;
    reject-password) n=1 password=not-the-password refused="wrong credentials" ;;
    reject-otp) n=2 refused="the code was refused" ;;
    reject-group) n=3 refused="no group .nobody.; it offers: Staff members, Administrators" ;;
    reject-no-certificate) n=4 refused="requires a client certificate" ;;
    reject-rogue-certificate) n=4 refused="certificate" ;;
    reject-untrusted) n=11 refused="cannot verify the gateway certificate" ;;
    reject-changed) n=1 refused="matches no trusted_cert entry: connection blocked" ;;
    reject-server-restart) n=10 duration=30 meanwhile=restart refused="the session cannot be resumed|the gateway ended the session" ;;
    reject-session-timeout) n=12 duration=150 refused="ended the session|cannot be resumed" ;;
    *) return 1 ;;
    esac
    port=$((4400 + n))
    target=${target:-10.9.$n.1}
    nn=$(printf %02d "$n")
    log=/var/log/anyconnect/$nn.log
}

# The next code of alice, from the server's counter (HOTP).
next_code() {
    docker exec "$server" sh -c '
        counter=$(awk "/alice/ { print \$5 + 0 }" /etc/anyconnect/users/users.otp)
        oathtool --hotp -c "$counter" 3132333435363738393031323334353637383930'
}

meanwhile() {
    sleep 6
    case $1 in
    # The worker process holds the connection; the session outlives it.
    drop) docker exec "$server" sh -c "pkill -9 -P \$(cat /run/anyconnect/$nn/pid) -f ocserv-worker" ;;
    # What the server sends over UDP is lost, without a word.
    no-udp)
        docker exec "$server" sh -c "tc qdisc add dev eth0 root handle 1: prio &&
            tc filter add dev eth0 parent 1: protocol ip u32 match ip protocol 17 0xff match ip sport $port 0xffff action drop"
        ;;
    restart)
        docker exec "$server" sh -c "kill \$(cat /run/anyconnect/$nn/pid)"
        sleep 1
        docker exec -d "$server" sh /etc/anyconnect/instance.sh "$nn"
        ;;
    esac
}

connect() {
    if [ $client = openconnect ]; then
        # shellcheck disable=SC2086
        printf '%s\n' "$answers" | docker run --rm -i --network "$network" --cap-add NET_ADMIN \
            --device /dev/net/tun -v "$here/pki:/pki:ro" --entrypoint sh "$image" \
            /etc/anyconnect/stock-client.sh "$port" "$target" "$duration" $stock
    else
        docker run --rm --network "$network" -v "$root:/src:ro" -v omnitun-anyconnect-target:/target:ro \
            -e INTEROP_PKI=/src/interop/anyconnect/pki -e INTEROP_USERNAME=alice -e INTEROP_PASSWORD=$password \
            -e INTEROP_OTP=$code -e INTEROP_GROUP=$group -e INTEROP_TRUST=$trust -e INTEROP_DURATION=$duration \
            -e INTEROP_FLOOD=$flood -e INTEROP_EXPECT="$(printf %s "$expect" | tr ' ' ,)" \
            -e RUST_LOG="${RUST_LOG:-info,vpn_anyconnect=debug}" -e NO_COLOR=1 alpine:3.22.7 \
            /target/debug/examples/anyconnect-interop /src/interop/anyconnect/profiles.toml "$name" "$target"
    fi >>"$here/last-$name.log" 2>&1
}

fail() {
    echo "$1" >>"$here/last-$name.log"
    result=FAILED
}

run() { # scenario
    name=$1
    if ! scenario "$name"; then
        echo "FAILED  $name (not described in run.sh)"
        failed=1
        return
    fi
    if [ $client = openconnect ]; then
        [ -n "$stock" ] || { echo "skipped $name"; return; }
        output= refused=
    fi
    [ "$code" = next ] && code=$(next_code)
    seen=$(docker exec "$server" sh -c "cat $log | wc -l")
    : >"$here/last-$name.log"
    if [ -n "$meanwhile" ]; then meanwhile "$meanwhile" & fi
    connect
    status=$?
    wait
    sleep 1
    docker exec "$server" sh -c "cat $log" | tail -n +$((seen + 1)) >"$here/last-$name.server"
    result=ok
    refusal=
    case $name in
    reject-*)
        refusal=$(grep -E "^(Error|[0-9]+: |    )" "$here/last-$name.log" | tr '\n' ' ' | cut -c1-160)
        [ $status -ne 0 ] || fail "should have failed"
        tr '\n' ' ' <"$here/last-$name.log" | grep -qE "$refused" || fail "the client did not say: $refused"
        ;;
    *) [ $status -eq 0 ] || fail "exit status $status" ;;
    esac
    if [ -n "$output" ] && [ "$(grep -c "$output" "$here/last-$name.log")" -lt "${count:-1}" ]; then
        fail "the client did not say ${count:-1} times: $output"
    fi
    if [ -n "$server_log" ] && ! grep -qF "$server_log" "$here/last-$name.server"; then
        fail "the server did not log: $server_log"
    fi
    if grep -qF "$password" "$here/last-$name.log"; then fail "the password is in the client's log"; fi
    { echo "--- server"; cat "$here/last-$name.server"; } >>"$here/last-$name.log"
    rm -f "$here/last-$name.server"
    if [ $result = ok ]; then
        echo "ok      $name${refusal:+ (refused: $refusal)}"
        [ "${KEEP_LOGS:-0}" = 1 ] || rm -f "$here/last-$name.log"
    else
        echo "FAILED  $name (see interop/anyconnect/last-$name.log)"
        failed=1
    fi
}

all=$(sed -n 's/^name = "\(.*\)"/\1/p' "$here/profiles.toml")
names=${*:-$all}
failed=0
for name in $names; do run "$name"; done
exit $failed
