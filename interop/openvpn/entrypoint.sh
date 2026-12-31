#!/bin/sh
# Starts every server instance of servers/, each with its log in
# /var/log/openvpn. 10.99.0.1 is reachable through the routes pushed by
# the push-options server. An instance whose options this version does not
# know stops at once: run.sh skips its scenarios.
set -e
ip addr add 10.99.0.1/32 dev lo
mkdir -p /var/log/openvpn
# The option's name before 2.5.
[ "$OPENVPN" != 2.4 ] || sed -i 's/^data-ciphers/ncp-ciphers/' /etc/openvpn/servers/*.conf
python3 /etc/openvpn/lossy.py 1 8 20 24 >/var/log/openvpn/lossy.log 2>&1 &
for conf in /etc/openvpn/servers/*.conf; do
    name=${conf##*/}
    openvpn --cd /etc/openvpn --config "$conf" --log "/var/log/openvpn/${name%.conf}.log" &
done
wait
