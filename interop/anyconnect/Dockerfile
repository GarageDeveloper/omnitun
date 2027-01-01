# ocserv servers to test the AnyConnect engine against (see README.md).
# The same image runs the stock openconnect client for the check runs
# (CLIENT=openconnect ./run.sh).
FROM debian:trixie-slim
RUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -qy --no-install-recommends \
        ocserv openconnect openssl oathtool iproute2 iputils-ping procps >/dev/null \
    && rm -rf /var/lib/apt/lists/*
COPY common.conf entrypoint.sh instance.sh stock-client.sh /etc/anyconnect/
COPY servers /etc/anyconnect/servers
COPY groups /etc/anyconnect/groups
ENTRYPOINT ["/bin/sh", "/etc/anyconnect/entrypoint.sh"]
