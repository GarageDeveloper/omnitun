#!/usr/bin/env python3
"""Relays one UDP client to a server and prints the first control packets of
each side in hexadecimal: "> " from the client, "< " from the server. Run by
make-vectors.sh.

    record.py <listening port> <server port> <packets of each side>
"""

import select
import socket
import sys

DATA = (6, 9)  # P_DATA_V1, P_DATA_V2

port, server, count = map(int, sys.argv[1:])
front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
front.bind(("127.0.0.1", port))
back = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
back.connect(("172.31.0.2", server))
client = None
left = {">": count, "<": count}
while any(left.values()):
    for sock in select.select([front, back], [], [])[0]:
        packet, sender = sock.recvfrom(65536)
        side = ">" if sock is front else "<"
        if sock is front:
            client = sender
            back.send(packet)
        else:
            front.sendto(packet, client)
        if left[side] and packet[0] >> 3 not in DATA:
            left[side] -= 1
            print(side, packet.hex(), flush=True)
