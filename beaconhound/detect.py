"""Detection rules. Each maps to MITRE ATT&CK."""
import math
from collections import defaultdict
from dataclasses import dataclass, field

from .dns import parse_query


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    points: int
    mitre: str
    detail: str


def _entropy(s):
    if not s:
        return 0.0
    counts = defaultdict(int)
    for ch in s:
        counts[ch] += 1
    return -sum((c / len(s)) * math.log2(c / len(s)) for c in counts.values())


def _base_domain(name):
    parts = name.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else name


def detect_port_scans(packets, threshold=20, window=60.0):
    """One source touching many distinct ports on one host -> T1046."""
    hits = defaultdict(set)
    first = {}
    for p in packets:
        if p.proto == "TCP" and p.tcp_flags & 0x02:  # SYN
            key = (p.src, p.dst)
            hits[key].add(p.dport)
            first.setdefault(key, []).append(p.ts)
    findings = []
    for (src, dst), ports in hits.items():
        if len(ports) >= threshold:
            span = max(first[(src, dst)]) - min(first[(src, dst)])
            findings.append(Finding(
                "BH001", "Port scan", "high", 30, "T1046",
                f"{src} probed {len(ports)} distinct ports on {dst} in {span:.0f}s"))
    return findings


def detect_beacons(packets, min_hits=6, jitter=0.25):
    """Regular-interval connections to one host:port -> T1071."""
    groups = defaultdict(list)
    for p in packets:
        if p.proto == "TCP" and p.tcp_flags & 0x02:
            groups[(p.src, p.dst, p.dport)].append(p.ts)
    findings = []
    for (src, dst, dport), times in groups.items():
        times.sort()
        if len(times) < min_hits:
            continue
        gaps = [b - a for a, b in zip(times, times[1:]) if b - a > 0.5]
        if len(gaps) < min_hits - 1:
            continue
        mean = sum(gaps) / len(gaps)
        var = sum((g - mean) ** 2 for g in gaps) / len(gaps)
        if mean > 0 and math.sqrt(var) / mean < jitter:
            findings.append(Finding(
                "BH002", "Beaconing (possible C2)", "medium", 25, "T1071",
                f"{src} connected to {dst}:{dport} {len(times)} times every "
                f"~{mean:.0f}s (low jitter)"))
    return findings


def detect_dns_tunneling(packets, min_unique=25, min_label_len=20, min_entropy=3.5):
    """Long, random-looking, high-volume subdomains -> T1071.004."""
    queries = defaultdict(list)
    for p in packets:
        if p.proto == "UDP" and (p.dport == 53 or p.sport == 53):
            name = parse_query(p.payload)
            if name:
                queries[_base_domain(name)].append(name)
    findings = []
    for base, names in queries.items():
        first_labels = [n.split(".")[0] for n in names]
        longest = max(first_labels, key=len)
        ent = _entropy(longest)
        unique = len(set(names))
        if unique >= min_unique and len(longest) >= min_label_len and ent >= min_entropy:
            findings.append(Finding(
                "BH003", "Possible DNS tunneling", "high", 40, "T1071.004",
                f"{unique} unique subdomains of {base}; longest label "
                f"{len(longest)} chars, entropy {ent:.2f}"))
    return findings


def _mask(value):
    if len(value) <= 2:
        return "*" * len(value)
    return value[0] + "*" * (len(value) - 2) + value[-1]


def detect_cleartext_creds(packets):
    """Credentials readable in cleartext protocols -> T1040."""
    findings = []
    seen = set()
    for p in packets:
        if p.proto != "TCP" or not p.payload:
            continue
        text = p.payload.decode("latin-1", "replace")
        if p.dport == 80 and "Authorization: Basic" in text:
            for line in text.split("\r\n"):
                if line.startswith("Authorization: Basic "):
                    token = line.split("Basic ", 1)[1].strip()
                    key = (p.src, p.dst, token)
                    if key not in seen:
                        seen.add(key)
                        findings.append(Finding(
                            "BH004", "Cleartext HTTP credentials", "high", 35, "T1040",
                            f"{p.src} -> {p.dst}: HTTP Basic auth token {_mask(token)} "
                            f"(base64, decodes to a password)"))
        if p.dport == 21 and (text.startswith("USER ") or text.startswith("PASS ")):
            cmd, _, value = text.partition(" ")
            value = value.strip().split("\r")[0]
            key = (p.src, p.dst, cmd, value)
            if key not in seen:
                seen.add(key)
                findings.append(Finding(
                    "BH004", "Cleartext FTP credentials", "high", 35, "T1040",
                    f"{p.src} -> {p.dst}: FTP {cmd.strip()} {_mask(value)}"))
    return findings


RULES = [detect_port_scans, detect_beacons, detect_dns_tunneling, detect_cleartext_creds]


def analyze(packets):
    findings = []
    for rule in RULES:
        findings.extend(rule(packets))
    score = min(100, sum(f.points for f in findings))
    return score, findings
