"""Generate SYNTHETIC pcap files for demos and tests. No real traffic."""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))


def eth_ip(src, dst, proto, payload):
    src_b = bytes(int(x) for x in src.split("."))
    dst_b = bytes(int(x) for x in dst.split("."))
    ip = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(payload), 1, 0x4000, 64, proto, 0)
    ip += src_b + dst_b
    return b"\xaa" * 6 + b"\xbb" * 6 + b"\x08\x00" + ip + payload


def tcp(sport, dport, flags=0x02, payload=b""):
    return struct.pack(">HHIIBBHHH", sport, dport, 0, 0, 0x50, flags, 8192, 0, 0) + payload


def udp(sport, dport, payload):
    return struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload


def dns_query(name):
    q = struct.pack(">HHHHH", 0x1234, 0x0100, 1, 0, 0) + b"\x00\x00"
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode("ascii")
    return q + b"\x00\x00\x01\x00\x01"


def write_pcap(path, packets):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, frame in packets:
            sec = int(ts)
            usec = int((ts - sec) * 1e6)
            f.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
            f.write(frame)


def base_ts():
    return 1700000000.0


def normal_traffic():
    pkts, t = [], base_ts()
    for i in range(5):
        t += 3.1
        pkts.append((t, eth_ip("192.168.1.10", "93.184.216.34", 6, tcp(50000 + i, 443))))
    for i, name in enumerate(["example.com", "github.com", "python.org"]):
        pkts.append((t + i, eth_ip("192.168.1.10", "8.8.8.8", 17, udp(53000, 53, dns_query(name)))))
    return pkts


def port_scan():
    pkts, t = [], base_ts()
    for port in range(1, 41):
        t += 0.05
        pkts.append((t, eth_ip("10.0.0.5", "192.168.1.20", 6, tcp(44444, port))))
    return pkts


def beacon():
    pkts, t = [], base_ts()
    for i in range(8):
        t += 30.0
        pkts.append((t, eth_ip("192.168.1.50", "203.0.113.9", 6, tcp(40000, 8443))))
    return pkts


def dns_tunnel():
    pkts, t = [], base_ts()
    for i in range(30):
        t += 1.0
        import hashlib
        label = hashlib.md5(f"tunnel-chunk-{i}".encode()).hexdigest()
        pkts.append((t, eth_ip("192.168.1.60", "8.8.8.8", 17,
                               udp(53535, 53, dns_query(label + ".evil-example.com")))))
    return pkts


def cleartext():
    pkts, t = [], base_ts()
    http = (b"GET /admin HTTP/1.1\r\nHost: intranet.local\r\n"
            b"Authorization: Basic YWRtaW46cGFzc3dvcmQxMjM=\r\n\r\n")
    pkts.append((t, eth_ip("192.168.1.70", "192.168.1.80", 6, tcp(51000, 80, 0x18, http))))
    pkts.append((t + 1, eth_ip("192.168.1.70", "192.168.1.90", 6, tcp(51001, 21, 0x18, b"USER backup\r\n"))))
    pkts.append((t + 2, eth_ip("192.168.1.70", "192.168.1.90", 6, tcp(51001, 21, 0x18, b"PASS s3cretftp\r\n"))))
    return pkts


SAMPLES = {
    "normal.pcap": normal_traffic,
    "portscan.pcap": port_scan,
    "beacon.pcap": beacon,
    "dns-tunnel.pcap": dns_tunnel,
    "cleartext-creds.pcap": cleartext,
}


def main():
    out = os.path.join(os.path.dirname(__file__), "generated")
    os.makedirs(out, exist_ok=True)
    for name, builder in SAMPLES.items():
        write_pcap(os.path.join(out, name), builder())
        print("wrote", os.path.join(out, name))


if __name__ == "__main__":
    main()
