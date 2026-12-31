#!/bin/sh
# Records the reference control packets of the engine's unit tests
# (crates/vpn-openvpn/tests/data/control-*): the first ones a stock OpenVPN
# 2.6 client and server exchange, with the key that protects them. Needs
# the servers: KEEP=1 ./run.sh tls-crypt
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=$(cd "$here/../../crates/vpn-openvpn/tests/data" && pwd)
record() { # name, server port, key, options
    cp "$here/pki/$3" "$out/control-$1.key"
    docker run --rm --network omnitun-interop-openvpn --cap-add NET_ADMIN --device /dev/net/tun \
        -v "$here/pki:/pki:ro" -v "$here/record.py:/record.py:ro" --entrypoint sh omnitun-interop-openvpn -c "
        timeout 30 python3 /record.py 1194 $2 4 &
        recorder=\$!
        sleep 1
        openvpn --client --dev tun --nobind --remote 127.0.0.1 1194 udp --ca /pki/ca.pem \
            --cert /pki/client-p256.pem --key /pki/client-p256.key --remote-cert-tls server $4 >/dev/null &
        wait \$recorder" >"$out/control-$1.txt"
    echo "control-$1: $(wc -l <"$out/control-$1.txt") packets"
}
record tls-auth 2007 tls-auth.key "--tls-auth /pki/tls-auth.key 1 --auth SHA256"
record tls-crypt 2008 tls-crypt.key "--tls-crypt /pki/tls-crypt.key"
record tls-crypt-v2 2020 v2-client.key "--tls-crypt-v2 /pki/v2-client.key"
