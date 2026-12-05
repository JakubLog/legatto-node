"""Minimal STUN binding responder (RFC 5389) for tests/compat.

Without a reachable STUN server, Tailscale's netcheck reports a send error and magicsock
rebinds its sockets in the middle of the test, which made the direct path flap. The DERP map
of the test has one STUN-only node pointing here.
"""
import socket
import struct
import sys

MAGIC = 0x2112A442
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((sys.argv[1], 3478))
while True:
    data, (host, port) = sock.recvfrom(2048)
    if len(data) < 20:
        continue
    msg_type, _length, magic = struct.unpack("!HHI", data[:8])
    if msg_type != 0x0001 or magic != MAGIC:  # binding request only
        continue
    txid = data[8:20]
    addr = struct.unpack("!I", socket.inet_aton(host))[0] ^ MAGIC
    attr = struct.pack("!HHBBHI", 0x0020, 8, 0, 0x01, port ^ (MAGIC >> 16), addr)  # XOR-MAPPED-ADDRESS
    sock.sendto(struct.pack("!HHI", 0x0101, len(attr), MAGIC) + txid + attr, (host, port))
