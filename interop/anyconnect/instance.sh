#!/bin/sh
# Starts server instance NN (servers/NN-*.conf): TCP and UDP port 4400+NN,
# tunnel address 10.9.NN.1, log /var/log/anyconnect/NN.log.
set -eu
nn=$1
n=${nn#0}
run=/run/anyconnect/$nn
extra=$(ls /etc/anyconnect/servers/"$nn"-*.conf)
mkdir -p "$run" /var/log/anyconnect
{
    cat /etc/anyconnect/common.conf
    echo "tcp-port = $((4400 + n))"
    grep -q '^udp-port' "$extra" || echo "udp-port = $((4400 + n))"
    echo "socket-file = $run/socket"
    echo "pid-file = $run/pid"
    echo "device = ac$n-"
    echo "ipv4-network = 10.9.$n.0/24"
    grep -q '^server-cert' "$extra" || echo "server-cert = /pki/server.pem
server-key = /pki/server.key"
    cat "$extra"
} >"$run/ocserv.conf"
exec ocserv -f --log-stderr -c "$run/ocserv.conf" >>"/var/log/anyconnect/$nn.log" 2>&1
