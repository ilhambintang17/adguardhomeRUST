#!/usr/bin/env python3
"""Prints the DHCP requests that reach an interface until killed."""
import socket
import sys

sniff = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
sniff.bind((sys.argv[1], 0))
while True:
    frame, addr = sniff.recvfrom(65535)
    if addr[2] == socket.PACKET_OUTGOING:
        continue
    if frame[12:14] == b"\x08\x00" and frame[23] == 17:
        udp = frame[14 + (frame[14] & 15) * 4:]
        if udp[2:4] == b"\0C":
            body = bytearray(udp[8:int.from_bytes(udp[4:6], "big")])
            body[4:8] = b"XXXX"  # the transaction id is random
            print("v4", frame[:6].hex(), socket.inet_ntoa(frame[26:30]),
                  socket.inet_ntoa(frame[30:34]), int.from_bytes(udp[:2], "big"),
                  "ttl=%d" % frame[22], frame[20:22].hex(), bytes(body).hex(), flush=True)
    elif frame[12:14] == b"\x86\xdd" and frame[20] == 17 and frame[56:58] == b"\x02\x23":
        body = bytearray(frame[62:54 + int.from_bytes(frame[58:60], "big")])
        body[1:4] = b"XXX"
        # The DUID in a solicit holds the current time.
        at = body.find(b"\0\x01\0\x01", 8)
        if at >= 0:
            body[at + 4:at + 8] = b"TTTT"
        print("v6", frame[:6].hex(), socket.inet_ntop(socket.AF_INET6, frame[22:38]),
              socket.inet_ntop(socket.AF_INET6, frame[38:54]), bytes(body).hex(), flush=True)
