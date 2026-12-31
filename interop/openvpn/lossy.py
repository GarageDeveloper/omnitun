#!/usr/bin/env python3
"""A bad network in front of the servers: port 3000+N relays to instance N
(port 2000+N) and drops, repeats or delays control packets, both ways.

    lossy.py <N>...

The faults follow from the client's rank on the port, so that a run can be
repeated. Data packets pass untouched: nothing sends those again.
"""

import heapq
import itertools
import random
import select
import socket
import sys
import time

DROP, REPEAT, DELAY = 0.15, 0.10, 0.20
# Dropped in a row, one way: more, and a packet sent again after 2, 4, 8 and
# 16 seconds would outlast the negotiation (60 s).
MAX_DROPS = 3
DATA = (6, 9)  # P_DATA_V1, P_DATA_V2

order = itertools.count()
waiting = []  # (when, order, send, packet)
readers = {}  # socket: what to do with a packet
poll = select.poll()
drops = {}  # by direction of a connection, in a row


def listen(sock, handler):
    readers[sock.fileno()] = (sock, handler)
    poll.register(sock, select.POLLIN)


def relay(rng, name, send, packet):
    now = time.monotonic()
    times = [now]
    if packet and packet[0] >> 3 not in DATA:
        chance = rng.random()
        what = None
        dropped = drops.get(name, 0)
        drops[name] = 0
        if chance < DROP and dropped < MAX_DROPS:
            times, what = [], "dropped"
            drops[name] = dropped + 1
        elif DROP <= chance < DROP + REPEAT:
            times, what = [now, now + 0.02], "repeated"
        elif DROP + REPEAT <= chance < DROP + REPEAT + DELAY:
            times, what = [now + 0.08], "delayed"
        if what:
            print(f"{name}: opcode {packet[0] >> 3}, {len(packet)} bytes {what}", flush=True)
    for when in times:
        heapq.heappush(waiting, (when, next(order), send, packet))


def serve(n):
    front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    front.bind(("0.0.0.0", 3000 + n))
    clients = {}

    def from_client(packet, client):
        if client not in clients:
            rank = len(clients) + 1
            back = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            back.connect(("127.0.0.1", 2000 + n))
            up, down = random.Random(f"{n} {rank} up"), random.Random(f"{n} {rank} down")
            clients[client] = (back, up, f"{n}/{rank}")
            listen(back, lambda reply, _: relay(
                down, f"{n}/{rank} from server", lambda p: front.sendto(p, client), reply))
        back, up, name = clients[client]
        relay(up, f"{name} from client", back.send, packet)

    listen(front, from_client)


for arg in sys.argv[1:]:
    serve(int(arg))
while True:
    timeout = max(0, waiting[0][0] - time.monotonic()) * 1000 if waiting else None
    for fd, _ in poll.poll(timeout):
        sock, handler = readers[fd]
        try:
            handler(*sock.recvfrom(65536))
        except OSError:
            pass  # the server is not up yet, or the client is gone
    while waiting and waiting[0][0] <= time.monotonic():
        _, _, send, packet = heapq.heappop(waiting)
        try:
            send(packet)
        except OSError:
            pass
