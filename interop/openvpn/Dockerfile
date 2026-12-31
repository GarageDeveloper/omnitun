# OpenVPN servers (2.6 unless run.sh asks for another version) to test the OpenVPN engine against the reference
# implementation (see README.md). The same image runs the stock openvpn
# client for the check runs (CLIENT=openvpn ./run.sh), driven by
# stock-client.py.
ARG ALPINE=3.22.7
FROM alpine:$ALPINE
ARG OPENVPN=2.6
RUN apk add --no-cache "openvpn~$OPENVPN" openssl iproute2 python3
ENV OPENVPN=$OPENVPN
COPY common.conf auth.sh entrypoint.sh stock-client.py lossy.py /etc/openvpn/
COPY servers /etc/openvpn/servers
ENTRYPOINT ["/bin/sh", "/etc/openvpn/entrypoint.sh"]
