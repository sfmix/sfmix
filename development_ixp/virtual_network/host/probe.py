#!/usr/bin/env python3
"""Runs inside each emulated host. Sends numbered layer 2 frames and counts every copy that arrives.

Reads a JSON job on stdin, prints a JSON result on stdout. check.py drives it.
Three kinds of frame per VLAN: broadcast, unicast to a MAC nobody owns, unicast to a real host.
"""
import collections
import json
import select
import socket
import struct
import sys
import time

ETHERTYPE = 0x88B5  # IEEE local experimental
HEADER = struct.Struct("!4sIHHBIH")  # magic, run, source host, vlan, kind, sequence, destination host
MAGIC = b"IXLB"
BROADCAST, UNKNOWN, KNOWN = range(3)
SOL_PACKET, PACKET_AUXDATA, PACKET_OUTGOING = 263, 8, 4
AUXDATA = struct.Struct("=IIIHHHH")
VLAN_VALID = 1 << 4

job = json.load(sys.stdin)
sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
sock.setsockopt(SOL_PACKET, PACKET_AUXDATA, 1)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
sock.bind((job["interface"], 0))
sock.setblocking(False)
my_mac = sock.getsockname()[4]

vlan_of_tag = {a["tag"]: a["vlan"] for a in job["attachments"]}  # tag 0 = untagged
copies = collections.Counter()  # (source, frame vlan, vlan it arrived in, kind, sequence, destination) -> copies
storm = False


def receive(until):
    global storm
    while (wait := until - time.time()) > 0:
        if not select.select([sock], [], [], wait)[0]:
            return
        data, aux, _, address = sock.recvmsg(256, 64)
        if address[2] == PACKET_OUTGOING:
            continue
        tag = 0
        for level, kind, value in aux:
            if level == SOL_PACKET and kind == PACKET_AUXDATA:
                status, _, _, _, _, tci, _ = AUXDATA.unpack(value[: AUXDATA.size])
                tag = tci & 0xFFF if status & VLAN_VALID else 0
        if data[12:14] != struct.pack("!H", ETHERTYPE) or data[14:18] != MAGIC:
            continue
        _, run, source, vlan, kind, sequence, destination = HEADER.unpack_from(data, 14)
        if run != job["run"]:
            continue
        key = (source, vlan, vlan_of_tag.get(tag, -tag), kind, sequence, destination)
        copies[key] += 1
        if copies[key] >= job["storm_at"]:
            storm = True  # stop sending, keep the evidence
            return


def send(attachment, kind, sequence, mac, destination=0xFFFF):
    tag = struct.pack("!HH", 0x8100, attachment["tag"]) if attachment["tag"] else b""
    body = HEADER.pack(MAGIC, job["run"], job["id"], attachment["vlan"], kind, sequence, destination)
    try:
        sock.send(mac + my_mac + tag + struct.pack("!H", ETHERTYPE) + body.ljust(50, b"\0"))
    except OSError:
        pass  # link is down: shows up as loss


late = time.time() - job["start"]
receive(job["start"])
sequence = 0
while time.time() < job["start"] + job["duration"] and not storm:
    for attachment in job["attachments"]:
        send(attachment, BROADCAST, sequence, b"\xff" * 6)
        send(attachment, UNKNOWN, sequence, bytes([0x02, 0xDE, 0xAD, 0, job["id"] >> 8, job["id"] & 0xFF]))
        for peer in attachment["peers"]:
            send(attachment, KNOWN, sequence, bytes.fromhex(peer["mac"].replace(":", "")), peer["id"])
    sequence += 1
    receive(job["start"] + sequence * job["interval"])
if not storm:
    receive(time.time() + 3)
json.dump({"sent": sequence, "late": late, "storm": storm, "copies": [[*k, n] for k, n in copies.items()]}, sys.stdout)
