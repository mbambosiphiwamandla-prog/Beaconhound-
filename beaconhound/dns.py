"""Tiny DNS question-section parser (queries only)."""
import struct


def parse_query(payload):
    """Return the queried name for a DNS query payload, or None."""
    if len(payload) < 12:
        return None
    _tid, flags, qdcount = struct.unpack(">HHH", payload[0:6])
    if flags & 0x8000 or qdcount < 1:  # responses not needed
        return None
    pos, labels = 12, []
    while pos < len(payload):
        length = payload[pos]
        pos += 1
        if length == 0:
            break
        if length & 0xC0:  # compression pointer: unusual in a query
            return None
        if pos + length > len(payload):
            return None
        try:
            labels.append(payload[pos:pos + length].decode("ascii", "replace"))
        except UnicodeDecodeError:
            return None
        pos += length
    if not labels or pos + 4 > len(payload):
        return None
    return ".".join(labels)
