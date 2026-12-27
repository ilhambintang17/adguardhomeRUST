#!/usr/bin/env python3
"""A DHCPv4, DHCPv6 and RA client on one end of a veth pair.

Sends a fixed scenario and prints every frame the server sends back, one line
each, with the fields that do not differ between two runs.
"""
import select
import socket
import struct
import sys
import time

IFACE = sys.argv[1]
MAC = bytes.fromhex("020000000001")
MAC2 = bytes.fromhex("020000000002")

sniff = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
sniff.bind((IFACE, 0))
tx = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
tx.bind((IFACE, 0))


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def udp4(src, dst, sport, dport, payload, src_mac, dst_mac):
    udp = struct.pack("!4H", sport, dport, 8 + len(payload), 0) + payload
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                       socket.inet_aton(src), socket.inet_aton(dst))
    head = head[:10] + struct.pack("!H", checksum(head)) + head[12:]
    return dst_mac + src_mac + b"\x08\x00" + head + udp


def link_local(mac):
    eui = bytes([mac[0] ^ 2]) + mac[1:3] + b"\xff\xfe" + mac[3:]
    return b"\xfe\x80" + b"\0" * 6 + eui


def udp6(src, dst, sport, dport, payload, src_mac, dst_mac):
    udp = struct.pack("!4H", sport, dport, 8 + len(payload), 0) + payload
    pseudo = src + dst + struct.pack("!I3xB", len(udp), 17)
    udp = udp[:6] + struct.pack("!H", checksum(pseudo + udp) or 0xFFFF) + udp[8:]
    head = struct.pack("!IHBB", 0x60000000, len(udp), 17, 1) + src + dst
    return dst_mac + src_mac + b"\x86\xdd" + head + udp


def v4(kind, mac=MAC, xid=1, flags=0x8000, ciaddr="0.0.0.0", giaddr="0.0.0.0", opts=()):
    packet = struct.pack("!BBBBIHH4s4s4s4s16s192x", 1, 1, 6, 0, xid, 0, flags,
                         socket.inet_aton(ciaddr), b"\0" * 4, b"\0" * 4,
                         socket.inet_aton(giaddr), mac)
    packet += bytes([99, 130, 83, 99, 53, 1, kind])
    for code, value in opts:
        packet += bytes([code, len(value)]) + value
    packet += b"\xff"
    return packet + b"\0" * max(0, 300 - len(packet))


def opt(code, value):
    return struct.pack("!HH", code, len(value)) + value


def v6(kind, xid, mac=MAC, server=None, address=None, extra=b""):
    packet = bytes([kind]) + xid.to_bytes(3, "big")
    packet += opt(1, b"\0\x03\0\x01" + mac)
    if server:
        packet += opt(2, server)
    ia = b"\0\0\0\x07" + b"\0" * 8
    if address:
        ia += opt(5, address + b"\0" * 8)
    return packet + opt(3, ia) + opt(6, b"\0\x17") + extra


server_duid = None
server_link = None


def describe(frame):
    """A stable description of a frame from the server, or None."""
    global server_duid, server_link
    dst, src, ethertype = frame[:6], frame[6:12], frame[12:14]
    if src in (MAC, MAC2):
        return None
    head = "eth %s" % dst.hex()
    if ethertype == b"\x08\x00":
        ihl = (frame[14] & 15) * 4
        ip = frame[14:14 + ihl]
        if ip[9] != 17:
            return None
        udp = frame[14 + ihl:]
        sport, dport, length, _ = struct.unpack("!4H", udp[:8])
        if sport != 67:
            return None
        pseudo = ip[12:20] + struct.pack("!BBH", 0, 17, length)
        good = checksum(ip) == 0 and checksum(pseudo + udp[:length]) == 0
        # Kernel sockets leave UDP checksums to the peer on veth.
        ok = "" if good else " partial-checksum"
        return "%s v4 %s>%s %d>%d ttl=%d%s %s" % (
            head, socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20]), sport,
            dport, ip[8], "" if dst.hex() == "ffffffffffff" else ok, udp[8:length].hex())
    if ethertype == b"\x86\xdd":
        ip = frame[14:54]
        body = frame[54:]
        source = socket.inet_ntop(socket.AF_INET6, ip[8:24])
        dest = socket.inet_ntop(socket.AF_INET6, ip[24:40])
        if ip[6] == 58 and body[0] == 134:
            return "%s ra %s>%s hop=%d %s" % (head, source, dest, ip[7],
                                              (body[:2] + body[4:]).hex())
        if ip[6] != 17:
            return None
        sport, dport, length, _ = struct.unpack("!4H", body[:8])
        if sport != 547:
            return None
        payload = body[8:length]
        at = 4
        while at + 4 <= len(payload):
            code, size = struct.unpack("!HH", payload[at:at + 4])
            if code == 2:
                server_duid = payload[at + 4:at + 4 + size]
                server_link = src
                # The DUID holds the time at which the server started.
                payload = payload[:at + 8] + b"\0\0\0\0" + payload[at + 12:]
            at += 4 + size
        return "%s v6 %s>%s %d>%d hop=%d %s" % (head, source, dest, sport, dport,
                                                ip[7], payload.hex())
    return None


def receive(seconds):
    got = []
    end = time.monotonic() + seconds
    while (left := end - time.monotonic()) > 0:
        if select.select([sniff], [], [], left)[0]:
            frame, addr = sniff.recvfrom(65535)
            if addr[2] != socket.PACKET_OUTGOING:
                line = describe(frame)
                if line:
                    got.append(line)
    return got


def step(name, frame, wait=0.6):
    tx.send(frame)
    lines = receive(wait)
    replies = sorted(line for line in lines if " ra " not in line)
    print("== " + name)
    for line in replies:
        print(line)


def send4(name, dst="255.255.255.255", dst_mac=b"\xff" * 6, src="0.0.0.0", **kw):
    mac = kw.get("mac", MAC)
    step(name, udp4(src, dst, 68, 67, v4(**kw), mac, dst_mac))


def send6(name, mac=MAC, **kw):
    group = bytes.fromhex("ff020000000000000000000000010002")
    step(name, udp6(link_local(mac), group, 546, 547, v6(mac=mac, **kw), mac,
                    bytes.fromhex("333300010002")))


ip = socket.inet_aton
SERVER = ip("192.0.2.2")
ra = [line for line in receive(2.5) if " ra " in line]
print("== router advertisement")
print(ra[0] if ra else "none")

PRL = (55, bytes([1, 3, 6, 12, 15, 28, 51]))
send4("discover broadcast", kind=1, opts=[(12, b"Client One"), PRL])
send4("discover unicast", kind=1, flags=0, xid=2, opts=[PRL])
send4("request selecting", kind=3, xid=3, opts=[(50, ip("192.0.2.100")), (54, SERVER), (12, b"Client One"), PRL])
send4("request unicast reply", kind=3, flags=0, xid=4, opts=[(50, ip("192.0.2.100")), (54, SERVER)])
send4("init reboot wrong address", kind=3, xid=5, opts=[(50, ip("192.0.2.105"))])
send4("init reboot wrong net", kind=3, xid=6, opts=[(50, ip("198.51.100.5"))])
send4("renew", kind=3, xid=7, flags=0, ciaddr="192.0.2.100")
send4("relay discover", kind=1, xid=8, mac=MAC2, giaddr="192.0.2.50", opts=[(82, b"\x01\x02ab")])
send4("release", kind=7, xid=9, ciaddr="192.0.2.100", opts=[(54, SERVER)])
send4("discover after release", kind=1, xid=10, opts=[PRL])
send4("request again", kind=3, xid=11, opts=[(50, ip("192.0.2.100")), (54, SERVER)])
send4("decline", kind=4, xid=12, opts=[(50, ip("192.0.2.100")), (54, SERVER)])
send4("inform ignored", kind=8, xid=13, ciaddr="192.0.2.100")

send6("solicit", kind=1, xid=21)
first = socket.inet_pton(socket.AF_INET6, "2001:db8::100")
send6("request", kind=3, xid=22, server=server_duid, address=first)
send6("renew", kind=5, xid=23, server=server_duid, address=first)
send6("rebind", kind=6, xid=24, address=first)
send6("wrong server id", kind=3, xid=25, server=b"\0\x03\0\x01" + MAC2, address=first)
send6("release", kind=8, xid=26, server=server_duid, address=first)
send6("information request", kind=11, xid=27)
send6("rapid commit", kind=1, xid=28, mac=MAC2, extra=opt(14, b""))
