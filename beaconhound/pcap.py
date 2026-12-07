"""Minimal classic-libpcap reader (Ethernet / IPv4 / TCP / UDP), stdlib only.

Scope: classic .pcap files with Ethernet link type. pcapng, IPv6, and
fragment reassembly are out of scope; the CLI says so clearly.
"""
import struct
from dataclasses import dataclass

MAGIC_LE = b"\xd4\xc3\xb2\xa1"
MAGIC_BE = b"\xa1\xb2\xc3\xd4"
MAGIC_LE_NS = b"\x4d\x3c\xb2\xa1"
MAGIC_BE_NS = b"\xa1\xb2\x3c\x4d"


class PcapError(Exception):
    """Raised for unreadable or unsupported captures."""


@dataclass
class Packet:
    ts: float
    src: str
    dst: str
    proto: str  # "TCP" or "UDP"
    sport: int
    dport: int
    tcp_flags: int
    payload: bytes


def _ipv4_addr(b):
    return ".".join(str(x) for x in b)


def read_pcap(path):
    """Yield Packet objects from a classic pcap file."""
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 24:
        raise PcapError(f"{path}: too short to be a pcap file")
    magic = data[:4]
    if magic == MAGIC_LE or magic == MAGIC_LE_NS:
        endian, nano = "<", magic == MAGIC_LE_NS
    elif magic == MAGIC_BE or magic == MAGIC_BE_NS:
        endian, nano = ">", magic == MAGIC_BE_NS
    else:
        raise PcapError(f"{path}: not a classic pcap (pcapng is not supported)")
    _vermaj, _vermin, _tz, _sig, _snap, linktype = struct.unpack(
        endian + "HHIIII", data[4:24]
    )
    if linktype != 1:
        raise PcapError(f"{path}: unsupported link type {linktype} (need Ethernet)")
    off = 24
    while off + 16 <= len(data):
        ts_sec, ts_sub, incl, _orig = struct.unpack(endian + "IIII", data[off:off + 16])
        off += 16
        frame = data[off:off + incl]
        off += incl
        ts = ts_sec + ts_sub / (1e9 if nano else 1e6)
        pkt = _parse_frame(ts, frame)
        if pkt is not None:
            yield pkt


def _parse_frame(ts, frame):
    if len(frame) < 14:
        return None
    ethertype = struct.unpack(">H", frame[12:14])[0]
    pos = 14
    if ethertype == 0x8100:  # 802.1Q VLAN tag
        if len(frame) < 18:
            return None
        ethertype = struct.unpack(">H", frame[16:18])[0]
        pos = 18
    if ethertype != 0x0800:  # IPv4 only
        return None
    if len(frame) < pos + 20:
        return None
    ihl = (frame[pos] & 0x0F) * 4
    proto = frame[pos + 9]
    frag = struct.unpack(">H", frame[pos + 6:pos + 8])[0]
    if frag & 0x1FFF:  # not the first fragment: skip
        return None
    src = _ipv4_addr(frame[pos + 12:pos + 16])
    dst = _ipv4_addr(frame[pos + 16:pos + 20])
    body = frame[pos + ihl:]
    if proto == 6:
        if len(body) < 20:
            return None
        sport, dport = struct.unpack(">HH", body[0:4])
        doff = ((body[12] >> 4) & 0x0F) * 4
        flags = body[13]
        return Packet(ts, src, dst, "TCP", sport, dport, flags, body[doff:])
    if proto == 17:
        if len(body) < 8:
            return None
        sport, dport = struct.unpack(">HH", body[0:4])
        return Packet(ts, src, dst, "UDP", sport, dport, 0, body[8:])
    return None
